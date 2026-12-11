#!/usr/bin/env python3
"""校验双行 TXT / ASM 的修改，并写入独立的 SOB 回封目录。"""

import argparse
import codecs
import json
import os
import re
import shutil
import struct
import sys
import uuid
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path

import opcodelist as dialect
from disassembler import (DISPLAY_TOKEN, EXTRA_FIELDS_PATH, Sob, SobError, analyze, collect_sources, digest,
                          display_bytes, find_messages, json_text, message_fields, render_texts, require,
                          restore_display_bytes, restore_text_line, text_entries, validate_targets, write_json)

STRING_LINE = re.compile(r'^(\s*\.string sid=)(\S+) (".*")$')
CONTROL = re.compile(dialect.CONTROL_PATTERN)


@dataclass(slots=True)
class FilePlan:
    relative: str
    source_sha256: str
    source_size: int
    output: bytes
    changes: list = field(default_factory=list)
    strategies: list = field(default_factory=list)


@dataclass(slots=True)
class RepackPlan:
    source: Path
    root: Path
    edits: Path
    destination: Path
    manifest_sha256: str
    source_encoding: str
    target_encoding: str
    files: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    blocked: list = field(default_factory=list)
    projection_hashes: dict = field(default_factory=dict)
    dependency_hashes: dict = field(default_factory=dict)

    def summary(self):
        changes = [change for file in self.files for change in file.changes]
        return {"status": "fail" if self.blocked or self.conflicts else "pass",
                "files": len(self.files), "changed_files": sum(bool(file.changes) for file in self.files),
                "changed_entries": len(changes),
                "longer_entries": sum(change["delta"] > 0 for change in changes),
                "text_byte_delta": sum(change["delta"] for change in changes),
                "file_byte_delta": sum(len(file.output) - file.source_size for file in self.files),
                "strategies": sorted({strategy for file in self.files for strategy in file.strategies}) or ["identity"],
                "conflicts": self.conflicts, "blocked": self.blocked,
                "output": str(self.destination), "source_encoding": self.source_encoding,
                "target_encoding": self.target_encoding,
                "runtime_validation": "not_verified"}


def cancelled(event):
    require(not (event and event.is_set()), "CANCELLED", "操作已取消，未发布回封文件。")


def read_text_changes(path, sob, messages, source_encoding, target_encoding):
    raw = path.read_bytes()
    require(raw.startswith(codecs.BOM_UTF8), "TEXT_ENCODING", f"{path.name} 必须保存为 UTF-8 带 BOM。")
    lines = raw.decode("utf-8-sig", errors="strict").splitlines()
    expected = render_texts(sob, messages, source_encoding, target_encoding).decode("utf-8-sig").splitlines()
    require(lines[:4] == expected[:4], "TEXT_HEADER",
            f"{sob.relative}：文件头、源哈希、编码或分片信息不匹配，请使用本次导出的文本。")
    body = [line for line in lines[4:] if line.strip()]
    canonical = [line for line in expected[4:] if line.strip()]
    entries = text_entries(sob, messages, source_encoding)
    require(len(body) == len(canonical), "TEXT_SET", f"{sob.relative}：条目缺失、重复或有多余行；每条原文和译文应各占一行，换行使用 \\n。")
    changes = {}
    for number, entry in enumerate(entries):
        index = number * 3
        detail = f'{sob.relative} 第 {entry["idx"]:08d} 条'
        require(body[index] == canonical[index], "TEXT_METADATA", detail + "：条目编号、位置或标签被修改。")
        require(body[index + 1] == canonical[index + 1], "SOURCE_LINE", detail + "：○ 原文行被修改或已错位。")
        prefix = f'●{entry["idx"]:08d}●{entry["tag"]}●'
        require(body[index + 2].startswith(prefix), "TEXT_SEPARATOR", detail + "：● 译文行的编号或分隔符有误。")
        value = restore_text_line(body[index + 2][len(prefix):])
        if value != entry["source"]:
            changes[entry["object_id"]] = value
    return changes


def read_asm_changes(path, baseline, sob, messages, source_encoding):
    current = path.read_text(encoding="utf-8-sig").splitlines()
    expected = baseline.decode("utf-8").splitlines()
    require(len(current) == len(expected), "ASM_STRUCTURE", f"{sob.relative}：本方言只允许修改已有 .string 的字符串值。")
    entries = {entry["object_id"]: entry for entry in text_entries(sob, messages, source_encoding)}
    changes = {}
    for line_number, (old, new) in enumerate(zip(expected, current), 1):
        if old == new:
            continue
        a, b = STRING_LINE.fullmatch(old), STRING_LINE.fullmatch(new)
        require(a is not None and b is not None and (a[1], a[2]) == (b[1], b[2]), "ASM_STRUCTURE",
                f"{sob.relative} ASM 第 {line_number} 行：指令、标签及结构字段不可修改。")
        sid = b[2]
        object_id = sid.partition(":")[2]
        require(sid == f"{sob.src_id}:{object_id}" and object_id in entries,
                "ASM_ID", f"{sob.relative}：字符串对象身份不匹配。")
        try:
            value = json.loads(b[3])
        except json.JSONDecodeError as error:
            raise SobError("ASM_STRING", f"{sob.relative} 第 {line_number} 行：字符串引号或 JSON 转义有误。") from error
        require(isinstance(value, str), "ASM_STRING", f"{sob.relative}：.string 值必须是字符串。")
        if value != entries[object_id]["source"]:
            changes[object_id] = value
    return changes


def encode_change(entry, value, message, source_encoding, target_encoding, relative):
    source_encoding = entry.get("encoding", source_encoding)
    detail = f'{relative} 第 {entry["idx"]:08d} 条'
    require(entry["policy"] != "frozen", "FROZEN", detail + "：原字节无法完整解码，此条已锁定。")
    require(value or not entry["source"], "EMPTY_TARGET", detail + "：译文被清空，请保留原文或填写译文。")
    require(not any(character in value for character in "\r\0"), "TEXT_LINE", detail + "：不能插入独立回车或 NUL；TXT 换行使用 \\n。")
    require("$" not in value, "TEXT_FIELD_CONTROL", detail + "：字段中不要添加 $，消息结束符由回封器保留。")
    source_tokens = [token[0] for token in DISPLAY_TOKEN.finditer(entry["source"]) if token[1] != "LBRACE"]
    target_tokens = [token[0] for token in DISPLAY_TOKEN.finditer(value) if token[1] != "LBRACE"]
    require(source_tokens == target_tokens and "{" not in DISPLAY_TOKEN.sub("", value),
            "PLACEHOLDER", detail + "：控制字节占位符被删除、移动或修改；字面左花括号使用 {{LBRACE}}。")
    source_controls = CONTROL.findall(entry["source"])
    target_controls = CONTROL.findall(value)
    if message.prefix_size == 0:
        source_controls = re.findall(r"%[-+ #0-9.*]*[a-zA-Z%]", entry["source"])
        target_controls = re.findall(r"%[-+ #0-9.*]*[a-zA-Z%]", value)
    require(source_controls == target_controls, "CONTROL_SEQUENCE",
            detail + "：正文中的控制符或控制标签被修改，请保留原有顺序。")
    original = message.payload[entry["raw_start"]:entry["raw_end"]]
    original_display, _ = display_bytes(original, source_encoding)
    require(original_display.replace("\u3000", " ") == entry["source"], "TEXT_IDENTITY",
            detail + "：字段投影与原始字节不一致。")
    visible = list(value)
    # 译文只显示普通空格；仍相同的文字片段恢复其原始全角间距。
    if "\u3000" in original_display:
        for block in SequenceMatcher(None, entry["source"], value, autojunk=False).get_matching_blocks():
            for index in range(block.size):
                if original_display[block.a + index] == "\u3000":
                    visible[block.b + index] = "\u3000"
    try:
        payload = restore_display_bytes("".join(visible), target_encoding)
    except UnicodeEncodeError as error:
        character = error.object[error.start:error.end]
        candidates = []
        for codec in ("gbk", "gb18030", "cp932", "utf-8"):
            try:
                character.encode(codec)
                candidates.append(codec)
            except UnicodeEncodeError:
                pass
        raise SobError("ENCODING", detail + f"：译文编码 {target_encoding} 无法表示『{character}』；"
                       + "可表示的编码有 " + "、".join(candidates) + "。修改项目编码后需重新导出；还须确认游戏支持该编码。") from error
    require(b"\0" not in payload, "MESSAGE_TERMINATOR", detail + "：译文编码引入了 NUL，不能用于此脚本记录。")
    if entry["tag"] == "choice":
        require(b"%" not in payload, "CHOICE_TEXT", detail + "：选项中不能引入动态格式符 %。")
    return payload


def encode_indentation(raw, source_encoding, target_encoding):
    if source_encoding == target_encoding or not raw:
        return raw
    text, _ = display_bytes(raw, source_encoding)
    # 只转码保留片段里的全角空格；语音头和控制字节继续按原值保存。
    for match in reversed(list(re.finditer("\u3000+", text))):
        start = len(restore_display_bytes(text[:match.start()], source_encoding))
        end = len(restore_display_bytes(text[:match.end()], source_encoding))
        raw = raw[:start] + match[0].encode(target_encoding) + raw[end:]
    return raw


def rebuild(sob, code, messages, changes, source_encoding, target_encoding):
    entries = {entry["object_id"]: entry for entry in text_entries(sob, messages, source_encoding)}
    if source_encoding != target_encoding:
        changes = dict(changes)
        for object_id, entry in entries.items():
            if entry["policy"] != "frozen":
                changes.setdefault(object_id, entry["source"])
    if not changes:
        return sob.data, [], []
    data = bytearray(sob.data)
    records, strategies, modified_records = [], set(), []
    relocations = dict(sob.relocations)
    new_offsets = {}
    local_refs = sorted((target, site) for site, (kind, target) in sob.relocations.items() if kind == "LOCAL")
    sites = sorted(sob.relocations)
    from bisect import bisect_left

    grouped = {}
    for object_id, value in sorted(changes.items()):
        entry = entries[object_id]
        message = messages[entry["message_offset"]]
        payload = encode_change(entry, value, message, source_encoding, target_encoding, sob.relative)
        if payload == message.payload[entry["raw_start"]:entry["raw_end"]]:
            continue
        grouped.setdefault(message.offset, {})[entry["field_id"]] = (entry, payload)
    if source_encoding != target_encoding:
        for message in messages.values():
            if message.kind == "msg":
                grouped.setdefault(message.offset, {})

    for offset, field_changes in sorted(grouped.items()):
        message = messages[offset]
        payload_parts, field_records = [], []
        position, new_position = 0, 0
        for field in message_fields(message, source_encoding):
            start, end = field["raw_start"], field["raw_end"]
            gap = message.payload[position:start]
            if message.kind == "msg":
                gap = encode_indentation(gap, source_encoding, target_encoding)
            change = field_changes.get(field["field_id"])
            encoded = change[1] if change else message.payload[start:end]
            if message.kind == "choice":
                stride = len(encoded) + dialect.CHOICE_ENTRY_PREFIX_SIZE + 1
                require(stride <= dialect.CHOICE_ENTRY_MAX, "CHOICE_LENGTH",
                        f'{sob.relative} {field["field_id"]}：选项文本编码后为 {len(encoded)} 字节，上限为 252 字节。')
                gap = gap[:-2] + bytes([stride]) + gap[-1:]
            payload_parts.append(gap)
            new_position += len(gap)
            if change:
                entry, encoded = change
                field_records.append({"idx": entry["idx"], "object_id": entry["object_id"],
                                      "tag": field["tag"], "field_offset": new_position,
                                      "before_bytes": end - start, "after_bytes": len(encoded),
                                      "delta": len(encoded) - (end - start)})
            payload_parts.append(encoded)
            new_position += len(encoded)
            position = end
        tail = message.payload[position:]
        if message.kind == "msg":
            tail = encode_indentation(tail, source_encoding, target_encoding)
        payload_parts.append(tail)
        payload = b"".join(payload_parts)
        if payload == message.payload:
            continue
        if message.kind == "msg":
            require(payload.endswith(dialect.MESSAGE_SUFFIX), "MESSAGE_TERMINATOR", sob.relative)
        first = bisect_left(sites, message.offset)
        require(first == len(sites) or sites[first] >= message.end, "RECORD_HAS_FIXUP",
                f'{sob.relative} M{offset:08X}：记录内存在其他重定位字段，无法安全改写。')
        old_size = len(message.payload)
        require(sob.magic != "SOB1" or len(payload) == old_size, "GLOBAL_TEXT_LENGTH",
                f"{sob.relative}：全局菜单文本仅支持编码后等长修改，描述符与容量保持原值。")
        if len(payload) == old_size:
            destination = message.offset
            start = sob.image_start + destination + message.prefix_size
            data[start:start + old_size] = payload
            strategies.add("in_place")
        else:
            destination = len(data) - sob.image_start
            require(destination + len(payload) + 4 <= 0xFFFFFFFF, "IMAGE_TOO_LARGE", sob.relative)
            prefix = sob.image[message.offset:message.offset + message.prefix_size]
            data.extend(prefix + payload + b"\0")
            strategies.add("pointer_rewrite")
            index = bisect_left(local_refs, (message.offset, -1))
            affected = []
            while index < len(local_refs) and local_refs[index][0] < message.end:
                target, site = local_refs[index]
                delta = target - message.offset
                require(delta <= message.prefix_size, "INTERIOR_REFERENCE",
                        f'{sob.relative} M{offset:08X}：有指针指向正文内部，暂不能改变此条长度。')
                affected.append((site, destination + delta))
                index += 1
            require(affected, "MESSAGE_REFERENCE", sob.relative)
            for site, target in affected:
                struct.pack_into("<I", data, sob.relocation_fields[site], target)
                relocations[site] = ("LOCAL", target)
        new_offsets[message.offset] = (destination, payload)
        modified_records.append((message, destination, len(payload)))
        for record in field_records:
            record.update(original_offset=message.offset, output_message_offset=destination,
                          output_offset=destination + message.prefix_size + record.pop("field_offset"))
            records.append(record)
        if not field_records:
            records.append({"idx": None, "object_id": f"M{message.offset:08X}:indentation",
                            "tag": "indentation", "original_offset": message.offset,
                            "output_message_offset": destination, "output_offset": destination + message.prefix_size,
                            "before_bytes": len(message.payload), "after_bytes": len(payload),
                            "delta": len(payload) - len(message.payload)})
    if sob.magic != "SOB1":
        struct.pack_into("<I", data, sob.image_start - 4, len(data) - sob.image_start)
    result = Sob(bytes(data), sob.relative)
    rebuilt_code = result.decode_code()
    fresh_messages, _ = find_messages(result, rebuilt_code)
    require(result.relocations == relocations, "RELOCATION_VERIFY", sob.relative)
    require(result.image[:sob.code_size] == sob.image[:sob.code_size], "CODE_CHANGED", sob.relative)
    require(code == rebuilt_code, "CODE_CHANGED", sob.relative)
    require(len(messages) == len(fresh_messages), "MESSAGE_SET", sob.relative)
    for message in messages.values():
        destination, payload = new_offsets.get(message.offset, (message.offset, message.payload))
        fresh = fresh_messages.get(destination)
        require(fresh is not None and fresh.kind == message.kind
                and fresh.line == message.line and fresh.payload == payload,
                "MESSAGE_VERIFY", f"{sob.relative}：重解析后的消息值不一致。")
    # 除明确授权的字段/等长正文外，旧文件的所有字节必须保持。
    restored = bytearray(result.data[:len(sob.data)])
    restored[sob.image_start - 4:sob.image_start] = sob.data[sob.image_start - 4:sob.image_start]
    for site, reference in relocations.items():
        if reference != sob.relocations[site]:
            at = sob.relocation_fields[site]
            restored[at:at + 4] = sob.data[at:at + 4]
    for message, destination, size in modified_records:
        if size == len(message.payload):
            at = sob.image_start + destination + message.prefix_size
            restored[at:at + size] = sob.data[at:at + size]
    require(bytes(restored) == sob.data, "PRESERVATION_VERIFY", sob.relative)
    return result.data, records, sorted(strategies)


def safe_projection_path(root, relative):
    path = (root / relative).resolve()
    require(root in path.parents, "PROJECTION_PATH", f"编辑文件路径越出工程目录：{relative}")
    return path


def preview(source, edits, output, progress=None, cancel_event=None, target_encoding=None):
    source, edits, output = Path(source).resolve(), Path(edits).resolve(), Path(output).resolve()
    root, paths, candidates = collect_sources(source)
    require(output != root and root not in output.parents and output not in root.parents,
            "OUTPUT", "回封目录必须与源目录分开，不能覆盖源文件。")
    require(output != edits and edits not in output.parents and output not in edits.parents,
            "OUTPUT", "回封目录必须与文本工程分开。")
    require(not output.exists(), "OUTPUT_EXISTS", f"输出目录已存在，请另存到新目录：{output}")
    manifest_path = edits / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    require(manifest.get("tool_version") == dialect.TOOL_VERSION and manifest.get("dialect_id") == dialect.DIALECT_ID
            and manifest.get("dialect_sha256") == digest(Path(dialect.__file__).read_bytes())
            and manifest.get("extra_fields_sha256") == digest(EXTRA_FIELDS_PATH.read_bytes()),
            "VERSION", "文本工程与当前工具/方言版本不匹配，请使用当前版本重新导出。")
    source_encoding = codecs.lookup(manifest["source_encoding"]).name
    projection_encoding = codecs.lookup(manifest["target_encoding"]).name
    target_encoding = codecs.lookup(target_encoding or projection_encoding).name
    plan = RepackPlan(source, root, edits, output, digest(manifest_bytes), source_encoding, target_encoding)
    plan.dependency_hashes[str(EXTRA_FIELDS_PATH)] = digest(EXTRA_FIELDS_PATH.read_bytes())
    rows = manifest["files"]
    require(len(rows) == len(paths) and len({row["source"] for row in rows}) == len(rows),
            "CORPUS", "源脚本集合与文本工程不一致。")
    inventory = {path.relative_to(root).as_posix(): path for path in paths}
    require(set(inventory) == {row["source"] for row in rows}, "CORPUS", "源脚本文件缺失或集合不一致。")
    formats = {path: path.read_bytes()[:4] for path in candidates}
    libraries = [path for path in candidates if formats[path] == b"SOB2"]
    globals_files = [path for path in candidates if formats[path] == b"SOB1"]
    require(len(libraries) == len(globals_files) == 1, "CORPUS", "同目录必须有唯一的 SOB1 全局表和 SOB2 函数库。")
    library = Sob(libraries[0].read_bytes(), libraries[0].relative_to(root).as_posix())
    globals_sob = Sob(globals_files[0].read_bytes(), globals_files[0].relative_to(root).as_posix())
    for dependency, sob in ((libraries[0], library), (globals_files[0], globals_sob)):
        plan.dependency_hashes[str(dependency)] = sob.sha256
    library_starts = {instruction.offset for instruction in library.decode_code().instructions}
    present = {"text": (edits / "texts").is_dir(), "assembly": (edits / "asm").is_dir()}
    require(any(present.values()), "NO_PROJECTION", "未找到 texts 或 asm 文件夹，请先输出文本。")
    expected_projections = set()
    for key, folder in (("text", "texts"), ("assembly", "asm")):
        if not present[key]:
            continue
        require(all(row.get(key) for row in rows), "PROJECTION_SET", f"工程未声明 {folder} 编辑面，请重新导出。")
        expected = {safe_projection_path(edits, row[key]) for row in rows}
        actual = {path.resolve() for path in (edits / folder).rglob("*") if path.is_file() and path.suffix.lower() == ".txt"}
        require(expected == actual, "PROJECTION_SET", f"{folder} 文件缺失或混入了额外分片；必须保留完整文件集合。")
        expected_projections.update(expected)
    completed_bytes = 0
    total_bytes = sum(row["source_bytes"] for row in rows)
    for row in rows:
        cancelled(cancel_event)
        relative = row["source"]
        try:
            sob = Sob(inventory[relative].read_bytes(), relative)
            require(sob.sha256 == row["sha256"] and sob.src_id == row["src_id"],
                    "SOURCE_CHANGED", f"{relative}：源文件与导出时不同，不能套用旧译文。")
            code, messages, _, _, assembly, _ = analyze(sob, library_starts, len(globals_sob.variables),
                                                       library.image_size, source_encoding,
                                                       projection_encoding, present["assembly"])
            text_changes, asm_changes = {}, {}
            if present["text"]:
                path = safe_projection_path(edits, row["text"])
                plan.projection_hashes[str(path)] = digest(path.read_bytes())
                text_changes = read_text_changes(path, sob, messages, source_encoding, projection_encoding)
            if present["assembly"]:
                path = safe_projection_path(edits, row["assembly"])
                plan.projection_hashes[str(path)] = digest(path.read_bytes())
                asm_changes = read_asm_changes(path, assembly, sob, messages, source_encoding)
            changes = dict(text_changes)
            for object_id, value in asm_changes.items():
                if object_id in changes and changes[object_id] != value:
                    plan.conflicts.append({"source": relative, "object_id": object_id,
                                           "text": changes[object_id], "asm": value})
                else:
                    changes[object_id] = value
            if any(item["source"] == relative for item in plan.conflicts):
                continue
            result, records, strategies = rebuild(sob, code, messages, changes, source_encoding, target_encoding)
            output_sob = Sob(result, relative)
            validate_targets(output_sob, output_sob.decode_code(), library_starts,
                             len(globals_sob.variables), library.image_size)
            plan.files.append(FilePlan(relative, sob.sha256, len(sob.data), result, records, strategies))
        except (SobError, UnicodeError, OSError, json.JSONDecodeError) as error:
            plan.blocked.append({"source": relative, "error": str(error)})
        finally:
            completed_bytes += row["source_bytes"]
            if progress:
                progress(completed_bytes, total_bytes, relative)
    cancelled(cancel_event)
    return plan


def run(plan, progress=None, cancel_event=None):
    require(not plan.blocked and not plan.conflicts, "PREVIEW_BLOCKED", "有冲突或校验失败，请先处理预览中的条目。")
    require(not plan.destination.exists(), "OUTPUT_EXISTS", f"输出目录已存在：{plan.destination}")
    require(digest((plan.edits / "manifest.json").read_bytes()) == plan.manifest_sha256,
            "EDITS_CHANGED", "预览后工程清单发生变化，请重新预览。")
    for file_path, expected in {**plan.projection_hashes, **plan.dependency_hashes}.items():
        cancelled(cancel_event)
        require(digest(Path(file_path).read_bytes()) == expected, "EDITS_CHANGED", f"预览后文件发生变化：{file_path}")
    _, current_paths, _ = collect_sources(plan.source)
    require({path.relative_to(plan.root).as_posix() for path in current_paths} == {file.relative for file in plan.files},
            "SOURCE_CHANGED", "预览后源文件集合发生变化。")
    stage = plan.destination.with_name("." + plan.destination.name + "." + uuid.uuid4().hex[:8] + ".staging")
    stage.mkdir(parents=True)
    reports = []
    try:
        total_bytes = sum(file.source_size for file in plan.files)
        completed_bytes = 0
        for file in plan.files:
            cancelled(cancel_event)
            path = plan.root / file.relative
            require(digest(path.read_bytes()) == file.source_sha256, "SOURCE_CHANGED", file.relative)
            destination = stage / file.relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(file.output)
            require(destination.read_bytes() == file.output, "WRITE_VERIFY", file.relative)
            if not file.changes:
                require(file.output == path.read_bytes(), "IDENTITY_VERIFY", file.relative)
            reports.append({"source": file.relative, "source_sha256": file.source_sha256,
                            "output_sha256": digest(file.output), "changed_entries": len(file.changes),
                            "strategies": file.strategies or ["identity"], "changes": file.changes})
            completed_bytes += file.source_size
            if progress:
                progress(completed_bytes, total_bytes, file.relative)
        for file in plan.files:
            require(digest((plan.root / file.relative).read_bytes()) == file.source_sha256,
                    "SOURCE_CHANGED", file.relative)
        cancelled(cancel_event)
        report = {**plan.summary(), "tool_version": dialect.TOOL_VERSION,
                  "zero_edit_identity": "pass" if not any(file.changes for file in plan.files) else "not_applicable",
                  "preservation": "pass", "reparse": "pass", "files_report": reports}
        (stage / "_repack").mkdir()
        write_json(stage / "_repack" / "report.json", report)
        os.rename(stage, plan.destination)
        return report
    except Exception as error:
        log = plan.destination.with_name("." + plan.destination.name + ".last_failure.json")
        write_json(log, {"status": "fail", "error": str(error), "published": False,
                         "completed_files": len(reports), "source": str(plan.source)})
        checked = stage.resolve()
        require(checked.parent == plan.destination.parent and checked.name.startswith("." + plan.destination.name + "."),
                "STAGING_PATH", str(checked))
        shutil.rmtree(checked)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("edits", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--preview", action="store_true", help="只校验并显示修改预览，不写回封文件")
    parser.add_argument("--target-encoding", help="显式指定回封编码；与源编码不同时重编码全部可编辑字段")
    args = parser.parse_args()
    try:
        plan = preview(args.input, args.edits, args.output, target_encoding=args.target_encoding)
        print(json_text(plan.summary()), flush=True)
        if plan.blocked or plan.conflicts:
            return 1
        if not args.preview:
            report = run(plan)
            print(json_text({key: value for key, value in report.items() if key != "files_report"}))
    except (SobError, OSError, UnicodeError, KeyError, json.JSONDecodeError, LookupError) as error:
        print(json_text({"status": "fail", "error": str(error)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
