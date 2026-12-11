#!/usr/bin/env python3
"""只读解析 SCRIPT_CHS，导出双行 TXT、ASM 和绑定源身份的清单。"""

import argparse
import codecs
import hashlib
import io
import json
import os
import re
import struct
import sys
import shutil
import unicodedata
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import opcodelist as dialect

WORD = struct.Struct("<I")
PAIR = struct.Struct("<II")
DESCRIPTOR = struct.Struct("<BBII")
DISPLAY_TOKEN = re.compile(r"\{\{(LBRACE|[0-9A-F]{2}(?::[0-9A-F]{2})*)\}\}")
EXTRA_FIELDS_PATH = Path(__file__).with_name("extra_text_fields.json")
EXTRA_FIELDS = {}
for _field in json.loads(EXTRA_FIELDS_PATH.read_text(encoding="utf-8"))["fields"]:
    EXTRA_FIELDS.setdefault(_field["source"], []).append(_field)


class SobError(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(f"{code}: {detail}")


def require(condition, code, detail):
    if not condition:
        raise SobError(code, detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_text(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@dataclass(frozen=True, slots=True)
class Instruction:
    offset: int
    opcode: int
    operands: tuple
    end: int


@dataclass(frozen=True, slots=True)
class SwitchTable:
    start: int
    end: int
    sites: tuple


@dataclass(slots=True)
class Code:
    instructions: list = field(default_factory=list)
    switches: list = field(default_factory=list)
    blocked: dict | None = None


@dataclass(frozen=True, slots=True)
class Message:
    offset: int
    end: int
    line: int
    payload: bytes
    kind: str = "msg"
    prefix_size: int = dialect.MESSAGE_PREFIX_SIZE
    encoding: str | None = None


class Sob:
    def __init__(self, data, relative):
        self.data = data
        self.relative = relative
        self.sha256 = digest(data)
        self.src_id = digest((relative + "\0" + self.sha256).encode("utf-8"))[:24]
        require(len(data) >= 12, "HEADER", relative)
        require(data[:4] in dialect.MAGICS, "MAGIC", relative)
        self.magic = data[:4].decode("ascii")
        self.relocations = {}
        self.relocation_fields = {}
        self.tables = []
        self.variables = []
        self.fixups = []
        self.compile_base = None
        if self.magic == dialect.GLOBAL_MAGIC:
            self.parse_globals()
        else:
            self.parse_script()

    def word(self, offset):
        require(0 <= offset and offset + WORD.size <= len(self.data),
                "BOUNDS", f"{self.relative}: file offset {offset}")
        return WORD.unpack_from(self.data, offset)[0]

    def image_word(self, offset):
        require(0 <= offset and offset + WORD.size <= self.image_size,
                "BOUNDS", f"{self.relative}: image offset {offset}")
        return self.word(self.image_start + offset)

    @property
    def image(self):
        return self.data[self.image_start:self.image_start + self.image_size]

    def parse_script(self):
        self.reloc_size = self.word(4)
        end = dialect.FORMATS["header_size"] + self.reloc_size
        require(end + PAIR.size <= len(self.data), "HEADER", self.relative)
        position = dialect.FORMATS["header_size"]
        for kind in dialect.RELOCATION_KINDS:
            require(position + WORD.size <= end, "RELOCATION_TABLE", kind)
            count = self.word(position)
            position += WORD.size
            require(position + count * PAIR.size <= end, "RELOCATION_TABLE", kind)
            table = []
            for _ in range(count):
                site, target = PAIR.unpack_from(self.data, position)
                require(site not in self.relocations, "DUPLICATE_SITE", f"{self.relative}: {site}")
                self.relocations[site] = (kind, target)
                self.relocation_fields[site] = position + WORD.size
                table.append((site, target))
                position += PAIR.size
            self.tables.append(table)
        require(position + WORD.size == end and self.word(position) == 0,
                "RELOCATION_TABLE", f"{self.relative}: trailer")
        self.code_size, self.image_size = PAIR.unpack_from(self.data, end)
        self.image_start = end + PAIR.size
        require(self.image_start + self.image_size == len(self.data), "IMAGE_SIZE", self.relative)
        require(self.code_size <= self.image_size and self.code_size % dialect.CELL_SIZE == 0,
                "CODE_SIZE", self.relative)
        for site, (kind, target) in self.relocations.items():
            require(site + WORD.size <= self.image_size, "RELOCATION_RANGE", self.relative)
            require(site >= self.code_size or site % dialect.CELL_SIZE == 0,
                    "ALIGNMENT", self.relative)
            if kind == "LOCAL":
                require(target < self.image_size, "RELOCATION_RANGE", self.relative)
        bases = {(self.image_word(site) - target) & 0xFFFFFFFF
                 for site, target in self.tables[-1] if target < self.code_size}
        require(len(bases) <= 1, "COMPILE_BASE", self.relative)
        self.compile_base = next(iter(bases), None)

    def parse_globals(self):
        self.image_size = self.word(4)
        self.image_start = dialect.FORMATS["header_size"]
        self.code_size = 0
        self.variable_count_at = self.image_start + self.image_size
        position = self.variable_count_at
        count = self.word(position)
        position += WORD.size
        require(position + count * DESCRIPTOR.size + WORD.size <= len(self.data),
                "GLOBALS_TABLE", self.relative)
        for _ in range(count):
            entry = DESCRIPTOR.unpack_from(self.data, position)
            require(entry[2] < self.image_size, "GLOBALS_RANGE", self.relative)
            self.variables.append(entry)
            position += DESCRIPTOR.size
        self.fixup_count_at = position
        count = self.word(position)
        position += WORD.size
        require(position + count * PAIR.size <= len(self.data), "GLOBALS_TABLE", self.relative)
        for _ in range(count):
            site, target = PAIR.unpack_from(self.data, position)
            require(site + WORD.size <= self.image_size and target < self.image_size,
                    "GLOBALS_RANGE", self.relative)
            self.fixups.append((site, target))
            position += PAIR.size
        self.trailer_at = position

    def decode_code(self):
        code = Code()
        position = 0
        while position < self.code_size:
            opcode = self.image_word(position)
            spec = dialect.OPCODES.get(opcode)
            if spec is None:
                code.blocked = {"offset": position, "reason": "UNDEFINED_OPCODE",
                                "attempted": "T3", "settled": "T1"}
                break
            require(position not in self.relocations, "RELOCATED_OPCODE", self.relative)
            end = position + spec["length"]
            require(end <= self.code_size, "INSTRUCTION_TRUNCATED", self.relative)
            operands = tuple(self.image_word(site) for site in range(position + WORD.size, end, WORD.size))
            instruction = Instruction(position, opcode, operands, end)
            if spec["mnemonic"] == "switch":
                table_start = end
                sites = []
                while end + WORD.size <= self.code_size and self.image_word(end) != dialect.SWITCH_END:
                    sites.append(end)
                    end += WORD.size
                require(end + WORD.size <= self.code_size, "SWITCH_TERMINATOR", self.relative)
                end += WORD.size
                code.switches.append(SwitchTable(table_start, end, tuple(sites)))
            code.instructions.append(instruction)
            position = end
        return code

    def target(self, site):
        relocation = self.relocations.get(site)
        if relocation is not None:
            return relocation
        require(self.compile_base is not None, "COMPILE_BASE", self.relative)
        return "LOCAL", (self.image_word(site) - self.compile_base) & 0xFFFFFFFF


def validate_targets(sob, code, library_starts, globals_count, library_size):
    starts = {instruction.offset for instruction in code.instructions}
    branch_sites = set()
    for instruction in code.instructions:
        ordinal = dialect.BRANCH_OPERANDS.get(instruction.opcode)
        if ordinal is not None:
            branch_sites.add(instruction.offset + WORD.size * (ordinal + 1))
    for table in code.switches:
        branch_sites.update(table.sites)
    labels = {0} if starts else set()
    unresolved = []
    for site in sorted(branch_sites):
        kind, target = sob.target(site)
        if kind == "LOCAL":
            if code.blocked and target >= code.blocked["offset"]:
                unresolved.append({"site": site, "target": target, "reason": "TARGET_IN_UNDECODED_CODE"})
            else:
                require(target in starts, "BRANCH_BOUNDARY", f"{sob.relative}: {target}")
                labels.add(target)
        else:
            require(kind == "LIB" and target in library_starts,
                    "BRANCH_BOUNDARY", f"{sob.relative}: {kind}:{target}")
    for kind, target in sob.relocations.values():
        if kind == "G":
            require(target < globals_count, "GLOBAL_INDEX", sob.relative)
        elif kind == "LIB":
            require(target < library_size, "LIBRARY_RANGE", sob.relative)
    return labels, branch_sites, unresolved


def find_messages(sob, code):
    """通过各自 native 锚点识别普通消息与选项块。"""
    messages = {}
    joins = []
    image = sob.image
    for index, instruction in enumerate(code.instructions):
        if instruction.opcode != dialect.BY_NAME["native"]:
            continue
        native = sob.relocations.get(instruction.offset + WORD.size)
        if native not in (("N", dialect.MESSAGE_NATIVE), ("N", dialect.CHOICE_NATIVE)):
            continue
        require(index > 0, "MESSAGE_ANCHOR", sob.relative)
        previous = code.instructions[index - 1]
        require(previous.opcode == dialect.BY_NAME["push"] and previous.end == instruction.offset,
                "MESSAGE_ANCHOR", sob.relative)
        site = previous.offset + WORD.size
        ref = sob.relocations.get(site)
        require(ref is not None and ref[0] == "LOCAL", "MESSAGE_REFERENCE", sob.relative)
        start = ref[1]
        require(sob.code_size <= start <= len(image) - dialect.MESSAGE_PREFIX_SIZE
                and image[start:start + 1] == dialect.MESSAGE_PREFIX,
                "MESSAGE_RECORD", sob.relative)
        line = struct.unpack_from("<H", image, start + 1)[0]
        payload_at = start + dialect.MESSAGE_PREFIX_SIZE
        if native[1] == dialect.CHOICE_NATIVE:
            require(start + dialect.CHOICE_HEADER_SIZE <= len(image), "CHOICE_HEADER", sob.relative)
            count = image[start + dialect.MESSAGE_PREFIX_SIZE]
            require(count > 0, "CHOICE_COUNT", sob.relative)
            position = start + dialect.CHOICE_HEADER_SIZE
            for _ in range(count):
                require(position + dialect.CHOICE_ENTRY_PREFIX_SIZE < len(image), "CHOICE_ENTRY", sob.relative)
                size = image[position]
                end = position + size
                require(size >= dialect.CHOICE_ENTRY_PREFIX_SIZE + 1 and end <= len(image),
                        "CHOICE_SIZE", sob.relative)
                text = image[position + dialect.CHOICE_ENTRY_PREFIX_SIZE:end]
                require(text.endswith(b"\0") and b"\0" not in text[:-1] and b"%" not in text[:-1],
                        "CHOICE_TEXT", f"{sob.relative}：选项包含未支持的动态格式或无效终止符。")
                position = end
            end = position - 1
            kind = "choice"
        else:
            end = image.find(dialect.STRING_TERMINATOR, payload_at)
            require(end >= payload_at and image[payload_at:end].endswith(dialect.MESSAGE_SUFFIX),
                    "MESSAGE_RECORD", sob.relative)
            kind = "msg"
        messages[start] = Message(start, end + 1, line, image[payload_at:end], kind)
        record_id = ("C" if kind == "choice" else "M") + f"{start:08X}"
        joins.append({"id": f"J{site:08X}", "site": site, "owner_id": f"I{previous.offset:08X}",
                      "target_id": record_id, "target": start, "role": kind,
                      "call_id": f"I{instruction.offset:08X}"})
    for field in EXTRA_FIELDS.get(sob.relative, []):
        targets = ({("LOCAL", sob.variables[field["global_index"]][2])} if "global_index" in field
                   else {sob.relocations.get(site) for site in field["sites"]})
        require(len(targets) == 1, "UI_REFERENCE", sob.relative)
        reference = next(iter(targets))
        require(reference is not None and reference[0] == "LOCAL", "UI_REFERENCE", sob.relative)
        start = reference[1]
        end = image.find(b"\0", start)
        require(sob.code_size <= start <= end, "UI_RECORD", sob.relative)
        require(start not in messages, "UI_OVERLAP", sob.relative)
        messages[start] = Message(start, end + 1, 0, image[start:end], field["tag"], 0, field["encoding"])
        for site in field["sites"]:
            joins.append({"id": f"J{site:08X}", "site": site, "owner_id": f"F{site:08X}",
                          "target_id": f"U{start:08X}", "target": start, "role": field["tag"],
                          "field_role": field["role"], "call_id": None})
    last_end = sob.code_size
    for message in sorted(messages.values(), key=lambda item: item.offset):
        require(message.offset >= last_end, "MESSAGE_OVERLAP", sob.relative)
        last_end = message.end
    return messages, joins


def display_bytes(raw, encoding):
    """保留前缀转义避免字面 token 与控制字节混淆。"""
    pieces = []
    position = 0
    undecodable = 0
    while position < len(raw):
        remaining = raw[position:]
        try:
            text = remaining.decode(encoding, errors="strict")
            invalid = None
        except UnicodeDecodeError as error:
            text = remaining[:error.start].decode(encoding, errors="strict")
            invalid = (error.start, error.end)
        for character in text:
            if character == "{":
                pieces.append("{{LBRACE}}")
            elif character == "\n":
                pieces.append(character)
            elif ((character.isprintable() and unicodedata.category(character) != "Co")
                  or unicodedata.category(character) == "Zs"):
                pieces.append(character)
            else:
                pieces.append("{{" + ":".join(f"{byte:02X}" for byte in character.encode(encoding)) + "}}")
        if invalid is None:
            break
        begin, end = invalid
        pieces.append("{{" + ":".join(f"{byte:02X}" for byte in remaining[begin:end]) + "}}")
        undecodable += end - begin
        position += end
    return "".join(pieces), undecodable


def restore_display_bytes(text, encoding):
    result = bytearray()
    position = 0
    for token in DISPLAY_TOKEN.finditer(text):
        result.extend(text[position:token.start()].encode(encoding, errors="strict"))
        result.extend(b"{" if token[1] == "LBRACE" else bytes.fromhex(token[1].replace(":", "")))
        position = token.end()
    result.extend(text[position:].encode(encoding, errors="strict"))
    return bytes(result)


def make_regions(sob, code, messages):
    regions = []

    def add(start, end, kind, tier, evidence):
        if start == end:
            return
        regions.append({"id": f"R{start:08X}", "start": start, "end": end,
                        "kind": kind, "decode_tier": tier, "tier_evidence_refs": evidence,
                        "status": "opaque-preserved" if tier == "T0" else
                                  "structured-unknown" if tier == "T1" else "decoded",
                        "raw_sha256": digest(sob.data[start:end])})

    add(0, sob.image_start, "container", "T2", ["EV_CONTAINER"])
    if sob.magic == dialect.GLOBAL_MAGIC:
        position = 0
        for message in sorted(messages.values(), key=lambda item: item.offset):
            add(sob.image_start + position, sob.image_start + message.offset, "global-initializer", "T0", [])
            add(sob.image_start + message.offset, sob.image_start + message.end, "ui-record", "T2", ["EV_UI_FIELDS"])
            position = message.end
        add(sob.image_start + position, sob.variable_count_at, "global-initializer", "T0", [])
        add(sob.variable_count_at, sob.trailer_at, "globals-and-fixups", "T2", ["EV_GLOBALS"])
        add(sob.trailer_at, len(sob.data), "trailer", "T0", [])
        return regions
    position = 0
    decoded_end = code.blocked["offset"] if code.blocked else sob.code_size
    for table in code.switches:
        add(sob.image_start + position, sob.image_start + table.start,
            "instructions", "T3", ["EV_HOST_DISPATCH", "EV_REFERENCE_VM"])
        add(sob.image_start + table.start, sob.image_start + table.end,
            "switch-table", "T2", ["EV_SWITCH"])
        position = table.end
    add(sob.image_start + position, sob.image_start + decoded_end,
        "instructions", "T3", ["EV_HOST_DISPATCH", "EV_REFERENCE_VM"])
    add(sob.image_start + decoded_end, sob.image_start + sob.code_size,
        "undecoded-code-cells", "T1", ["EV_HOST_DISPATCH"])
    position = sob.code_size
    for message in sorted(messages.values(), key=lambda item: item.offset):
        add(sob.image_start + position, sob.image_start + message.offset,
            "unclassified-data", "T0", [])
        add(sob.image_start + message.offset, sob.image_start + message.end,
            "choice-record" if message.kind == "choice" else "message-record" if message.kind == "msg" else "ui-record", "T2",
            ["EV_CHOICE"] if message.kind == "choice" else ["EV_MESSAGE"] if message.kind == "msg" else ["EV_UI_FIELDS"])
        position = message.end
    add(sob.image_start + position, len(sob.data), "unclassified-data", "T0", [])
    return regions


EVIDENCE = {
    "EV_CONTAINER": {"kind": "derived", "source": "vm_analysis.md#ev_container"},
    "EV_GLOBALS": {"kind": "derived", "source": "vm_analysis.md#ev_globals"},
    "EV_HOST_DISPATCH": {"kind": "observed", "source": "vm_analysis.md#ev_host_dispatch"},
    "EV_REFERENCE_VM": {"kind": "derived", "source": "vm_analysis.md#ev_reference_vm"},
    "EV_SWITCH": {"kind": "derived", "source": "vm_analysis.md#ev_switch"},
    "EV_MESSAGE": {"kind": "derived", "source": "vm_analysis.md#ev_message"},
    "EV_CHOICE": {"kind": "observed", "source": "vm_analysis.md#ev_choice"},
    "EV_UI_FIELDS": {"kind": "derived", "source": "vm_analysis.md#ev_ui_fields"},
}


def certificate(sob, code, regions, joins):
    tiers = {f"T{number}": 0 for number in range(5)}
    for region in regions:
        tier = region["decode_tier"]
        length = region["end"] - region["start"]
        tiers[tier] += length
        if tier == "T1":
            region.update(cell_size=dialect.CELL_SIZE, cell_count=length // dialect.CELL_SIZE,
                          endianness=dialect.ENDIANNESS)
        elif tier in ("T2", "T3"):
            region.update(boundary_model="instruction" if tier == "T3" else "structured",
                          boundary_evidence_refs=region["tier_evidence_refs"],
                          structured_fields=[region["kind"]])
        if tier == "T3":
            region.update(length_algorithm="4*(1+operand_count[opcode]); switch is 8 bytes; table is separate T2",
                          operand_schema={spec["mnemonic"]: list(spec["operands"])
                                          for spec in dialect.OPCODES.values()})
    position = 0
    replay = bytearray()
    for region in regions:
        require(region["start"] == position, "COVERAGE", sob.relative)
        replay.extend(sob.data[region["start"]:region["end"]])
        position = region["end"]
    require(position == len(sob.data) and bytes(replay) == sob.data, "IDENTITY", sob.relative)
    # 独立重编码指令单元，避免仅用区间切片拼接声称验证了指令字段。
    for instruction in code.instructions:
        encoded = WORD.pack(instruction.opcode) + b"".join(WORD.pack(value) for value in instruction.operands)
        at = sob.image_start + instruction.offset
        require(encoded == sob.data[at:at + len(encoded)], "INSTRUCTION_IDENTITY", sob.relative)
    return {"schema_version": "1.1.0", "source": sob.relative, "src_id": sob.src_id,
            "source_sha256": sob.sha256, "source_size": len(sob.data), "layer_id": "L0",
            "intervals": regions, "evidence": EVIDENCE, "byte_coverage": 1.0,
            "structural_coverage": (tiers["T2"] + tiers["T3"]) / len(sob.data),
            "tier_coverage": tiers, "min_tier": min(region["decode_tier"] for region in regions),
            "instruction_coverage": tiers["T3"] / len(sob.data),
            "code_instruction_coverage": tiers["T3"] / sob.code_size if sob.code_size else "not_applicable",
            "declared_capabilities": ["coverage", "identity"],
            "capability_scopes": {name: {"scope_region_ids": [region["id"] for region in regions]}
                                  for name in ("coverage", "identity")},
            "tier_blocked": [code.blocked] if code.blocked else [],
            "roundtrip_identity": {"status": "pass", "scope": "readonly IR span replay and instruction word encoding",
                                   "asm_import": "not_verified", "edited_rebuild": "not_verified"},
            "tag_source_counts": {"anchor": len({join["target_id"] for join in joins}),
                                  "heuristic": 0, "unresolved": 0},
            "unresolved_data_bytes": tiers["T0"], "runtime_validation": "not_verified"}


def render_asm(sob, code, messages, labels, branch_sites, regions, source_encoding=dialect.SOURCE_ENCODING,
               target_encoding=None):
    out = io.StringIO()

    def line(text=""):
        out.write(text + "\n")

    def label(name):
        line()
        line(name + ":")

    def operand(site):
        if site in branch_sites:
            kind, target = sob.target(site)
            return ("lib::" if kind == "LIB" else "") + f"loc_{target:08X}"
        ref = sob.relocations.get(site)
        if ref is None:
            return str(sob.image_word(site))
        kind, target = ref
        if kind in ("LOCAL", "LIB"):
            return ("lib::" if kind == "LIB" else "") + f"addr_{target:08X}"
        return f"{kind}[{target}]"

    line(f"; {sob.relative}; source_sha256={sob.sha256}")
    line('; Only existing .string values may be edited; .opaque spans require the bound source file.')
    line(f'.dialect "{dialect.DIALECT_ID}" version "{dialect.TOOL_VERSION}"')
    line(f'.source_encoding "{codecs.lookup(source_encoding).name}"')
    line(f'.encoding "{codecs.lookup(target_encoding or source_encoding).name}"')
    line('.asm_encoding "utf-8"')
    line('.placeholder_protocol "reserved-lbrace-v1"')
    line(f'.source id={sob.src_id} path={json.dumps(sob.relative, ensure_ascii=False)}')
    line('.permissions "strings-only"')
    line('.section aliases')
    local_addresses = sorted({value for kind, value in sob.relocations.values() if kind == "LOCAL"})
    for address in local_addresses:
        line(f'.alias addr_{address:08X} = image_base + {address}')
    for address in sorted({value for kind, value in sob.relocations.values() if kind == "LIB"}):
        line(f'.extern lib::addr_{address:08X}')
    for site in sorted(branch_sites):
        kind, target = sob.target(site)
        if kind == "LIB":
            line(f'.extern lib::loc_{target:08X}')
    line('.section header')
    line(f'.signature "{sob.magic}" ; id=H00000000 off=0')
    if sob.magic == dialect.GLOBAL_MAGIC:
        line(f'.word {sob.image_size} ; id=H00000004 off=4 field=initializer_size')
    else:
        line(f'.word {sob.reloc_size} ; id=H00000004 off=4 field=relocation_size')
        position = dialect.FORMATS["header_size"]
        for kind, table in zip(dialect.RELOCATION_KINDS, sob.tables):
            line(f'.word {len(table)} ; id=H{position:08X} off={position} field={kind}_count')
            position += WORD.size
            for site, target in table:
                line(f'.reloc {kind}, {site}, {target} ; id=H{position:08X} off={position}')
                position += PAIR.size
        line(f'.word 0 ; id=H{position:08X} off={position} field=relocation_end')
        position += WORD.size
        line(f'.word {sob.code_size}, {sob.image_size} ; id=H{position:08X} off={position} field=code_and_image_size')
    line('.section image')
    line(f'.image_base file_offset={sob.image_start}')
    switches = {table.start: table for table in code.switches}
    if sob.magic == dialect.LIBRARY_MAGIC:
        labels = labels | {instruction.offset for instruction in code.instructions}
    for instruction in code.instructions:
        if instruction.offset in labels:
            label(f"loc_{instruction.offset:08X}")
        spec = dialect.OPCODES[instruction.opcode]
        args = [operand(instruction.offset + WORD.size * (number + 1))
                for number in range(len(instruction.operands))]
        line("    " + spec["mnemonic"] + (" " + ", ".join(args) if args else "") +
             f" ; id=I{instruction.offset:08X} image_off={instruction.offset} size={instruction.end - instruction.offset}")
        table = switches.get(instruction.end)
        if table is not None:
            line(f'    .table id=S{table.start:08X} count={len(table.sites)} tier=T2')
            for index, site in enumerate(table.sites):
                line(f'    .case {index}, {operand(site)} ; id=C{site:08X}')
            line(f'    .word {dialect.SWITCH_END} ; id=E{table.end - WORD.size:08X} field=switch_end')
    if code.blocked:
        for site in sorted(branch_sites):
            kind, target = sob.target(site)
            if kind == "LOCAL" and target >= code.blocked["offset"]:
                line(f'.alias loc_{target:08X} = image_base + {target} ; unresolved instruction boundary')
    for region in regions:
        if region["kind"] in ("container", "instructions", "switch-table", "globals-and-fixups"):
            continue
        start, end = region["start"], region["end"]
        if region["kind"] in ("message-record", "choice-record", "ui-record"):
            offset = start - sob.image_start
            message = messages[offset]
            record_id = ("U" if message.prefix_size == 0 else "C" if message.kind == "choice" else "M") + f"{offset:08X}"
            label(f'{"choice" if message.kind == "choice" else "msg"}_{offset:08X}')
            if message.prefix_size:
                line(f'    .byte 0 ; id={record_id} field=record_prefix')
                line(f'    .word16 {message.line} ; field=line_id')
            position = 0
            for entry in message_fields(message, source_encoding):
                field_start, field_end = entry["raw_start"], entry["raw_end"]
                if position < field_start:
                    raw = message.payload[position:field_start]
                    source_offset = sob.image_start + offset + message.prefix_size + position
                    line(f'    .opaque id={record_id}_{position} source_offset={source_offset} size={len(raw)} '
                         f'sha256={digest(raw)} ; message-control, read-only')
                line(f'    .string sid={sob.src_id}:{record_id}:{entry["field_id"]} '
                     f'{json.dumps(entry["source"], ensure_ascii=False)}')
                position = field_end
            if position < len(message.payload):
                raw = message.payload[position:]
                source_offset = sob.image_start + offset + message.prefix_size + position
                line(f'    .opaque id={record_id}_{position} source_offset={source_offset} size={len(raw)} '
                     f'sha256={digest(raw)} ; message-control, read-only')
            line('    .byte 0 ; field=terminator')
        elif region["decode_tier"] == "T1":
            line(f'; Undecoded code begins at image offset {start - sob.image_start}; T1 cells only.')
            for at in range(start, end, WORD.size):
                line(f'    .word {sob.word(at)} ; id=U{at:08X} off={at}')
        else:
            line(f'.opaque id={region["id"]} source_offset={start} size={end - start} '
                 f'sha256={region["raw_sha256"]} ; {region["kind"]}, read-only')
    if sob.magic == dialect.GLOBAL_MAGIC:
        line('.section globals')
        line(f'.word {len(sob.variables)} ; off={sob.variable_count_at} field=global_count')
        for index, (kind, flags, offset, extra) in enumerate(sob.variables):
            line(f'.global id=G{index:08X} type={kind} flags={flags} image_offset={offset} extra={extra}')
        line(f'.word {len(sob.fixups)} ; field=fixup_count')
        for index, (site, target) in enumerate(sob.fixups):
            line(f'.fixup id=F{index:08X} site={site} target={target}')
    return out.getvalue().encode("utf-8")


def analyze(sob, library_starts, globals_count, library_size, source_encoding=dialect.SOURCE_ENCODING,
            target_encoding=None, render_assembly=True):
    code = sob.decode_code()
    labels, branch_sites, unresolved = validate_targets(sob, code, library_starts, globals_count, library_size)
    messages, joins = find_messages(sob, code)
    regions = make_regions(sob, code, messages)
    cert = certificate(sob, code, regions, joins)
    entries = text_entries(sob, messages, source_encoding)
    cert["text_tag_counts"] = dict(Counter(entry["tag"] for entry in entries))
    cert["tag_source_counts"]["anchor"] = sum(entry["tag"] != "name" for entry in entries)
    cert["tag_source_counts"]["binding"] = sum(entry["tag"] == "name" for entry in entries)
    cert["validated_branch_targets"] = len(branch_sites) - len(unresolved)
    assembly = render_asm(sob, code, messages, labels, branch_sites, regions, source_encoding,
                          target_encoding) if render_assembly else b""
    return code, messages, joins, cert, assembly, unresolved


def message_fields(message, source_encoding):
    """把可编辑字段与原记录中的语音头、缩进、终止符分开。"""
    if message.prefix_size == 0:
        encoding = message.encoding or source_encoding
        text, bad_bytes = display_bytes(message.payload, encoding)
        return [{"tag": message.kind, "field_id": message.kind, "source": text.replace("\u3000", " "),
                 "raw_start": 0, "raw_end": len(message.payload), "encoding": encoding,
                 "policy": "frozen" if bad_bytes else "translatable", "layout": "referenced-cstring"}]
    if message.kind == "choice":
        payload = message.payload + b"\0"
        fields = []
        position = dialect.CHOICE_HEADER_SIZE - dialect.MESSAGE_PREFIX_SIZE
        for index in range(payload[0]):
            size = payload[position]
            raw_start = position + dialect.CHOICE_ENTRY_PREFIX_SIZE
            raw_end = position + size - 1
            text, bad_bytes = display_bytes(payload[raw_start:raw_end], source_encoding)
            fields.append({"tag": "choice", "field_id": f"choice_{index:04d}",
                           "source": text.replace("\u3000", " "),
                           "raw_start": raw_start, "raw_end": raw_end,
                           "policy": "frozen" if bad_bytes else "translatable",
                           "layout": "native-choice-block"})
            position += size
        require(position == len(payload), "CHOICE_SIZE", f"C{message.offset:08X}")
        return fields
    text, bad_bytes = display_bytes(message.payload, source_encoding)
    require(text.endswith("$"), "MESSAGE_TERMINATOR", f"M{message.offset:08X}")
    matches = [(name, match) for name, pattern in dialect.SPEAKER_LAYOUTS
               if (match := re.match(pattern, text)) is not None]
    require(len(matches) <= 1, "NAME_AMBIGUOUS", f"M{message.offset:08X}：人名头存在多个解释。")
    layout, header = matches[0] if matches else ("narration", None)
    require(not text.startswith("#") or header is not None, "NAME_LAYOUT",
            f"M{message.offset:08X}：未识别的人名头，不能当作正文导出。")
    spans = []
    if header and header["speaker"].strip(" \u3000"):
        spans.append(("name", header.start("speaker"), header.end("speaker")))
    body_start = header.end() if header else 0
    body_end = len(text) - 1
    while body_start < body_end and text[body_start] in " \u3000":
        body_start += 1
    while body_end > body_start and text[body_end - 1] in " \u3000":
        body_end -= 1
    spans.append(("msg", body_start, body_end))
    fields = []
    for tag, start, end in spans:
        value = text[start:end].replace("\u3000", " ")
        require("$" not in value, "TEXT_FIELD_CONTROL", f"M{message.offset:08X}：字段中存在未解析的结束符。")
        raw_start = len(restore_display_bytes(text[:start], source_encoding))
        raw_end = len(restore_display_bytes(text[:end], source_encoding))
        fields.append({"tag": tag, "field_id": tag, "source": value, "raw_start": raw_start, "raw_end": raw_end,
                       "policy": "frozen" if bad_bytes else "translatable", "layout": layout})
    return fields


def text_entries(sob, messages, source_encoding):
    entries = []
    for message in sorted(messages.values(), key=lambda item: item.offset):
        first_index = len(entries) + 1
        fields = message_fields(message, source_encoding)
        has_name = fields[0]["tag"] == "name"
        for field in fields:
            tag = field["tag"]
            record_id = ("U" if message.prefix_size == 0 else "C" if message.kind == "choice" else "M") + f"{message.offset:08X}"
            entries.append({**field, "idx": len(entries) + 1,
                            "object_id": f'{record_id}:{field["field_id"]}',
                            "message_offset": message.offset,
                            "offset": message.offset + message.prefix_size + field["raw_start"],
                            "tag_source": "binding" if tag == "name" else "anchor",
                            "pair": (first_index + 1 if tag == "name" else first_index) if has_name else None})
    return entries


def name_bindings(sob, entries):
    return [{"binding_id": f'{sob.src_id}:{entry["object_id"]}', "src_id": sob.src_id,
             "source": sob.relative, "source_sha256": sob.sha256,
             "name_entry_idx": entry["idx"], "msg_entry_idx": entry["pair"],
             "name_object_id": entry["object_id"],
             "msg_object_id": f'M{entry["message_offset"]:08X}:msg',
             "name_kind": "inline", "method": "call-structure", "layout": entry["layout"],
             "confidence": "derived", "evidence_refs": ["EV_MESSAGE"]}
            for entry in entries if entry["tag"] == "name"]


def text_line_value(value):
    return value.replace("\\", "\\\\").replace("\n", "\\n")


def restore_text_line(value):
    require(re.fullmatch(r"(?:[^\\]|\\[\\n])*", value) is not None,
            "TEXT_ESCAPE", r"文本转义无效：换行使用 \n，字面反斜杠使用 \\。")
    require(not any(character in value for character in "\r\n"), "TEXT_LINE", "每条原文和译文必须各占一行。")
    return re.sub(r"\\([\\n])", lambda match: "\n" if match[1] == "n" else "\\", value)


def render_texts(sob, messages, source_encoding, target_encoding):
    lines = [f"# TEXT/2 ir=1 tool={dialect.TOOL_VERSION} src_sha256={sob.sha256} src_id={sob.src_id} view=dialogue-fields-v1",
             f"# encoding source={source_encoding} target={target_encoding} file=utf-8-sig",
             "# scope kind=all range=ALL part=1/1", "# tags name msg choice label ui system ruby misc"]
    for entry in text_entries(sob, messages, source_encoding):
        pairing = f' pair={entry["pair"]:08d}' if entry["pair"] is not None else ""
        value = text_line_value(entry["source"])
        lines.extend([f'# idx={entry["idx"]:08d} off=0x{entry["offset"]:08X} tag={entry["tag"]} object_id={entry["object_id"]}{pairing}',
                      f'○{entry["idx"]:08d}○{entry["tag"]}○{value}',
                      f'●{entry["idx"]:08d}●{entry["tag"]}●{value}', ""])
    return ("\n".join(lines) + "\n").encode("utf-8-sig")


def collect_sources(source):
    require(source.exists(), "INPUT", str(source))
    root = source if source.is_dir() else source.parent
    candidates = sorted(path for path in root.rglob("*") if path.is_file() and path.suffix.lower() == ".sob")
    paths = candidates if source.is_dir() else [source]
    require(paths, "INPUT", "No .sob files")
    return root, paths, candidates


def run(source, output, baseline=None, verify_only=False, export_texts=True, export_asm=True,
        source_encoding=dialect.SOURCE_ENCODING, target_encoding=dialect.SOURCE_ENCODING,
        progress=None, cancel_event=None, export_ir=False):
    source, output = source.resolve(), output.resolve()
    root, paths, candidates = collect_sources(source)
    require(source != output and root not in output.parents and output not in source.parents,
            "OUTPUT", str(output))
    require(export_texts or export_asm, "NO_PROJECTION", "Select text or ASM")
    source_encoding = codecs.lookup(source_encoding).name
    target_encoding = codecs.lookup(target_encoding).name
    inventory = [{"sample": path.relative_to(root).as_posix(), "sha256": digest(path.read_bytes())} for path in paths]
    if baseline:
        previous = json.loads(baseline.read_text(encoding="utf-8"))
        expected = {row["source"]: row["sha256"] for row in previous["files"]}
        require(expected == {row["sample"]: row["sha256"] for row in inventory}, "BASELINE", str(baseline))
    formats = {path: path.read_bytes()[:4] for path in candidates}
    libraries = [path for path in candidates if formats[path] == dialect.LIBRARY_MAGIC.encode("ascii")]
    globals_files = [path for path in candidates if formats[path] == dialect.GLOBAL_MAGIC.encode("ascii")]
    require(len(libraries) == len(globals_files) == 1, "CORPUS", "Expected one SOB1 and one SOB2")
    library = Sob(libraries[0].read_bytes(), libraries[0].relative_to(root).as_posix())
    globals_sob = Sob(globals_files[0].read_bytes(), globals_files[0].relative_to(root).as_posix())
    library_starts = {instruction.offset for instruction in library.decode_code().instructions}
    if verify_only:
        require(output.is_dir(), "OUTPUT", str(output))
        stage = output
        old_manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        require(old_manifest["corpus"] == inventory, "BASELINE", "Export no longer matches input")
    else:
        require(not output.exists(), "OUTPUT_EXISTS", str(output))
        stage = output.with_name("." + output.name + "." + uuid.uuid4().hex[:8] + ".staging")
        require(not stage.exists(), "STAGING_EXISTS", str(stage))
        stage.mkdir(parents=True)
        if export_asm:
            (stage / "asm").mkdir()
        if export_texts:
            (stage / "texts").mkdir()
        if export_ir:
            (stage / "ir").mkdir()
        (stage / "reports").mkdir()
        write_json(stage / "reports" / "corpus.json", inventory)
    rows = []
    tiers = Counter()
    opcodes = Counter()
    shapes = Counter()
    certificates = []
    joins_all = []
    bindings_all = []
    total_source_bytes = sum(path.stat().st_size for path in paths)
    completed_source_bytes = 0
    try:
        for number, (path, identity) in enumerate(zip(paths, inventory), 1):
            require(not (cancel_event and cancel_event.is_set()), "CANCELLED", "Export cancelled")
            sob = Sob(path.read_bytes(), identity["sample"])
            require(sob.sha256 == identity["sha256"], "SOURCE_CHANGED", sob.relative)
            code, messages, joins, cert, assembly, unresolved = analyze(
                sob, library_starts, len(globals_sob.variables), library.image_size, source_encoding,
                target_encoding, export_asm)
            relative_asm = Path("asm") / (sob.relative + ".asm.txt")
            asm_path = stage / relative_asm
            if verify_only and export_asm:
                require(asm_path.read_bytes() == assembly, "PROJECTION_CHANGED", sob.relative)
            elif export_asm:
                asm_path.parent.mkdir(parents=True, exist_ok=True)
                asm_path.write_bytes(assembly)
            relative_text = Path("texts") / (sob.relative + ".txt")
            text_projection = render_texts(sob, messages, source_encoding, target_encoding) if export_texts else None
            if export_texts:
                text_path = stage / relative_text
                if verify_only:
                    require(text_path.read_bytes() == text_projection, "PROJECTION_CHANGED", sob.relative)
                else:
                    text_path.parent.mkdir(parents=True, exist_ok=True)
                    text_path.write_bytes(text_projection)
            require(digest(path.read_bytes()) == sob.sha256, "SOURCE_CHANGED", sob.relative)
            opcodes.update(dialect.OPCODES[item.opcode]["mnemonic"] for item in code.instructions)
            shapes[sob.magic] += 1
            tiers.update(cert["tier_coverage"])
            row = {"source": sob.relative, "src_id": sob.src_id, "sha256": sob.sha256,
                   "format": sob.magic, "source_bytes": len(sob.data), "code_bytes": sob.code_size,
                   "instructions": len(code.instructions), "relocations": len(sob.relocations),
                   "validated_branch_targets": cert["validated_branch_targets"],
                   "switch_tables": len(code.switches), "switch_entries": sum(len(table.sites) for table in code.switches),
                   "message_records": sum(message.kind == "msg" for message in messages.values()),
                   "message_calls": sum(join["role"] == "msg" for join in joins),
                   "ui_entries": cert["text_tag_counts"].get("ui", 0),
                   "system_entries": cert["text_tag_counts"].get("system", 0),
                   "choice_blocks": sum(message.kind == "choice" for message in messages.values()),
                   "choice_entries": cert["text_tag_counts"].get("choice", 0),
                   "name_entries": cert["text_tag_counts"].get("name", 0),
                   "text_entries": sum(cert["text_tag_counts"].values()),
                   "undecodable_message_bytes": sum(display_bytes(message.payload[field["raw_start"]:field["raw_end"]], field.get("encoding", source_encoding))[1]
                                                    for message in messages.values()
                                                    for field in message_fields(message, source_encoding)),
                   "tag_source_counts": cert["tag_source_counts"], "tier_coverage": cert["tier_coverage"],
                   "byte_coverage": 1.0, "structural_coverage": cert["structural_coverage"],
                   "instruction_coverage": cert["instruction_coverage"], "tier_blocked": cert["tier_blocked"],
                   "unresolved_branches": unresolved, "assembly": relative_asm.as_posix() if export_asm else None,
                   "assembly_sha256": digest(assembly) if export_asm else None,
                   "text": relative_text.as_posix() if export_texts else None,
                   "text_sha256": digest(text_projection) if export_texts else None,
                   "roundtrip_identity": cert["roundtrip_identity"]}
            rows.append(row)
            row["choice_calls"] = sum(join["role"] == "choice" for join in joins)
            if not verify_only:
                certificates.append(cert)
                joins_all.extend(dict(join, src_id=sob.src_id, source=sob.relative) for join in joins)
                bindings_all.extend(name_bindings(sob, text_entries(sob, messages, source_encoding)))
                if export_ir:
                    ir_path = stage / "ir" / (sob.relative + ".json")
                    ir_path.parent.mkdir(parents=True, exist_ok=True)
                    write_json(ir_path, {"schema": "sob-ir/1", "source": sob.relative,
                               "source_sha256": sob.sha256, "src_id": sob.src_id,
                               "source_encoding": source_encoding, "target_encoding": target_encoding,
                               "image_start": sob.image_start, "code_size": sob.code_size,
                               "intervals": cert["intervals"],
                               "instructions": [{"offset": item.offset, "end": item.end,
                                                 "opcode": item.opcode, "operands": item.operands}
                                                for item in code.instructions],
                               "relocations": [{"site": site, "kind": kind, "target": target}
                                               for site, (kind, target) in sob.relocations.items()],
                               "texts": text_entries(sob, messages, source_encoding), "joins": joins})
            if number % 25 == 0 or number == len(paths):
                print(f"{number}/{len(paths)} {sob.relative}", flush=True)
            if progress:
                completed_source_bytes += len(sob.data)
                progress(completed_source_bytes, total_source_bytes, sob.relative)
        _, final_paths, _ = collect_sources(source)
        final_inventory = [{"sample": path.relative_to(root).as_posix(), "sha256": digest(path.read_bytes())}
                           for path in final_paths]
        require(final_inventory == inventory, "SOURCE_CHANGED", "Corpus changed during export")
        if verify_only:
            require(rows == old_manifest["files"], "REPORT_CHANGED", "Regenerated reports differ")
            return {"status": "pass", "files": len(rows), "scope": "source binding, fresh ASM and reports, IR identity"}
        summary = {"files": len(rows), "source_bytes": sum(row["source_bytes"] for row in rows),
                   "code_bytes": sum(row["code_bytes"] for row in rows),
                   "instructions": sum(row["instructions"] for row in rows),
                   "relocations": sum(row["relocations"] for row in rows),
                   "switch_tables": sum(row["switch_tables"] for row in rows),
                   "switch_entries": sum(row["switch_entries"] for row in rows),
                   "validated_branch_targets": sum(row["validated_branch_targets"] for row in rows),
                   "globals": len(globals_sob.variables), "global_fixups": len(globals_sob.fixups),
                   "message_records": sum(row["message_records"] for row in rows),
                   "choice_blocks": sum(row["choice_blocks"] for row in rows),
                   "choice_entries": sum(row["choice_entries"] for row in rows),
                   "choice_calls": sum(row["choice_calls"] for row in rows),
                   "ui_entries": sum(row["ui_entries"] for row in rows),
                   "system_entries": sum(row["system_entries"] for row in rows),
                   "name_entries": sum(row["name_entries"] for row in rows),
                   "text_entries": sum(row["text_entries"] for row in rows),
                   "message_calls": sum(row["message_calls"] for row in rows), "formats": dict(shapes), "tier_coverage": dict(tiers),
                   "opcode_counts": dict(sorted(opcodes.items())),
                   "byte_coverage": 1.0, "instruction_coverage": tiers["T3"] / sum(tiers.values()),
                   "code_instruction_coverage": tiers["T3"] / sum(row["code_bytes"] for row in rows),
                   "structural_coverage": (tiers["T2"] + tiers["T3"]) / sum(tiers.values()),
                   "blocked_files": sum(bool(row["tier_blocked"]) for row in rows),
                   "unresolved_data_bytes": tiers["T0"], "heuristic_entries": 0,
                   "unresolved_text_role_entries": 0, "unclassified_data_role": "not_verified",
                   "roundtrip_identity": {"status": "pass", "scope": "read-only IR preservation only"},
                   "edited_repack": "not_verified", "asm_import": "not_verified",
                   "runtime_validation": "not_verified", "cross_source_generalization": "not_verified"}
        manifest = {"tool_version": dialect.TOOL_VERSION, "dialect_id": dialect.DIALECT_ID,
                    "source_directory": str(root), "source_input": str(source), "source_encoding": source_encoding,
                    "target_encoding": target_encoding, "text_encoding": "utf-8-sig", "asm_encoding": "utf-8",
                    "exports": {"texts": export_texts, "asm": export_asm, "ir": export_ir},
                    "dialect_sha256": digest(Path(dialect.__file__).read_bytes()),
                    "extra_fields_sha256": digest(EXTRA_FIELDS_PATH.read_bytes()),
                    "corpus": inventory, "summary": summary, "files": rows}
        write_json(stage / "manifest.json", manifest)
        with (stage / "reports" / "coverage.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for cert in certificates:
                stream.write(json_text(cert) + "\n")
        with (stage / "reports" / "message_joins.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for join in joins_all:
                stream.write(json_text(join) + "\n")
        with (stage / "reports" / "name_bindings.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for binding in bindings_all:
                stream.write(json_text(binding) + "\n")
        shape_report = {"declared": list(shapes), "observed": {name: {"entries": count, "texts": 0}
                         for name, count in shapes.items()}, "unmatched": {},
                        "nontext_shapes": {name: {"reason": "Container shape; text anchors are counted separately",
                                                  "evidence_refs": ["EV_CONTAINER"]} for name in shapes},
                        "corpus": {"manifest_sha256": digest((stage / "reports" / "corpus.json").read_bytes()),
                                   "scanned": inventory}}
        write_json(stage / "reports" / "shapes.json", shape_report)
        sanity = [{"sample": row["source"], "byte_size": row["source_bytes"],
                   "tags": {"msg": row["message_records"], "name": row["name_entries"],
                            "choice": row["choice_entries"], "ui": row["ui_entries"],
                            "system": row["system_entries"]},
                   **({"required_tags": [tag for tag, count in {
                       "msg": row["message_records"], "name": row["name_entries"],
                       "choice": row["choice_entries"], "ui": row["ui_entries"],
                       "system": row["system_entries"]}.items() if count]} if row["text_entries"] else
                      {"allow_empty": {"reason": "No proven editable text field in this file; unknown data retained",
                                       "evidence_refs": ["EV_MESSAGE", "EV_UI_FIELDS"]}})} for row in rows]
        write_json(stage / "reports" / "output_sanity.json", sanity)
        write_json(stage / "reports" / "rule_hits.json", {
            "message-native-push": sum(join["role"] == "msg" for join in joins_all),
            "choice-native-push": sum(join["role"] == "choice" for join in joins_all),
            "ui-fields": summary["ui_entries"], "system-fields": summary["system_entries"],
            "scan_candidates_promoted": 0})
        write_json(stage / "reports" / "choice_joins.json", [join for join in joins_all if join["role"] == "choice"])
        write_json(stage / "reports" / "extra_text_fields.json", json.loads(EXTRA_FIELDS_PATH.read_text(encoding="utf-8")))
        write_json(stage / "reports" / "window_hits.json", {"windows": [], "hits": 0, "reason": "Structural terminators; no heuristic scan window"})
        for name in ("README.md", "vm_analysis.md"):
            document = Path(__file__).with_name(name)
            if document.exists():
                shutil.copyfile(document, stage / name)
        os.rename(stage, output)
        return {"status": "pass", "scope": "readonly disassembly export", "summary": summary}
    except Exception as error:
        if not verify_only:
            checkpoint = {"status": "fail", "completed": len(rows),
                          "source_inventory": inventory, "error": str(error), "published": False}
            write_json(stage / "reports" / "checkpoint.json", checkpoint)
            if isinstance(error, SobError) and error.code == "CANCELLED":
                write_json(output.with_name("." + output.name + ".last_failure.json"), checkpoint)
                checked = stage.resolve()
                require(checked.parent == output.parent and checked.name.startswith("." + output.name + "."),
                        "STAGING_PATH", str(checked))
                shutil.rmtree(checked)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--no-asm", action="store_true")
    parser.add_argument("--no-texts", action="store_true")
    parser.add_argument("--export-ir", action="store_true", help="额外导出绑定源哈希的 IR，供排查使用")
    parser.add_argument("--source-encoding", default=dialect.SOURCE_ENCODING)
    parser.add_argument("--target-encoding", default=dialect.SOURCE_ENCODING)
    args = parser.parse_args()
    try:
        if args.verify_only:
            previous = json.loads((args.output / "manifest.json").read_text(encoding="utf-8"))
            args.no_asm = not previous.get("exports", {}).get("asm", True)
            args.no_texts = not previous.get("exports", {}).get("texts", False)
            args.source_encoding = previous["source_encoding"]
            args.target_encoding = previous.get("target_encoding") or args.source_encoding
            args.export_ir = previous.get("exports", {}).get("ir", False)
        result = run(args.input, args.output, args.baseline, args.verify_only,
                     not args.no_texts, not args.no_asm, args.source_encoding, args.target_encoding,
                     export_ir=args.export_ir)
    except (SobError, OSError, UnicodeError, LookupError, json.JSONDecodeError) as error:
        print(json_text({"status": "fail", "error": str(error)}), file=sys.stderr)
        return 1
    print(json_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
