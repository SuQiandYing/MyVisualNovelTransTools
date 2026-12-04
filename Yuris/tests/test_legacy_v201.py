"""Small format fixtures for the v201 adapter and the existing v300/v553 path."""
from __future__ import annotations

import hashlib
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import assembler as asm
import disassembler as dis


def legacy_file(instructions, *, encrypted=True):
    pool = bytearray()
    code = bytearray()
    for opcode, line, arguments in instructions:
        code += struct.pack("<BBI", opcode, len(arguments), line)
        for ordinal, value_type, value in arguments:
            if isinstance(value, bytes):
                length, offset = len(value), len(pool)
                pool += value
            else:
                length, offset = value
            code += struct.pack("<4I", ordinal, value_type, length, offset)
    header = struct.pack("<8I", int.from_bytes(b"YSTB", "little"), 201,
                         len(code), len(pool), 32 + len(code), 0, 0, 0)
    payload = bytes(code + pool)
    if encrypted:
        payload = bytes(b ^ 0x80 for b in payload)
    return header + payload


def literal(text):
    return b'M"' + text.encode("cp932") + b'" '


class LegacyTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = pathlib.Path(self.workspace.name)
        table_bytes = legacy_file([
            (34, 1, [(0, 3, b"H$01094 ( H@01313 ) "), (0, 3, literal("話者甲"))]),
            (34, 2, [(0, 3, b"H$01095 ( H@01313 ) "), (0, 3, literal("話者甲"))]),
            (34, 3, [(0, 3, b"H$01094 ( H@01313 ) "), (0, 3, literal("話者乙"))]),
            (34, 4, [(0, 3, b"H$01095 ( H@01313 ) "), (0, 3, literal("話者乙"))]),
        ])
        self.table_path = self.root / dis.DIALECT["legacy_profiles"][201]["speaker_table"]["file_name"]
        self.table_path.write_bytes(table_bytes)
        patch = mock.patch.dict(dis.DIALECT["legacy_profiles"][201]["speaker_table"],
                                {"sha256": hashlib.sha256(table_bytes).hexdigest()})
        patch.start()
        self.addCleanup(patch.stop)
        table = dis.parse(self.table_path)
        table.profile["speaker_table"]["original_pool_size"] = len(table.arg_data)
        table.profile["speaker_table"]["protected_sha256"] = dis.legacy_name_table_fingerprint(table)

    def parse(self, instructions, *, encrypted=True):
        return dis.parse(self.root / "scene.ybn", legacy_file(instructions, encrypted=encrypted))

    def test_name_pair_comes_from_name_table_and_preserves_body(self):
        doc = self.parse([(77, 10, [(0, 0, "話者甲「こんにちは」".encode("cp932"))])])
        entries = dis.extract_text_entries(doc)
        self.assertEqual([(e.tag, e.source) for e in entries],
                         [("name", "話者甲"), ("msg", "「こんにちは」")])
        self.assertEqual([e.pair_idx for e in entries], [2, 1])
        self.assertEqual(entries[0].source + entries[1].source, "話者甲「こんにちは」")
        self.assertEqual(doc.name_bindings[0]["method"], "name-table-prefix")

    def test_narrative_quotation_and_unknown_speakers_are_not_split(self):
        texts = ["問いかけると、別の人物が「そう」と目で答えた。", "未登録「台詞」", "「名前なし」"]
        for text in texts:
            with self.subTest(text=text):
                entries = dis.extract_text_entries(self.parse([(77, 1, [(0, 0, text.encode("cp932"))])]))
                self.assertEqual([(e.tag, e.source) for e in entries], [("msg", text)])

    def test_unclosed_dialogue_and_other_engine_openers(self):
        for body in ["「未完の台詞", "（心の声）", "『引用』"]:
            with self.subTest(body=body):
                entries = dis.extract_text_entries(self.parse([(77, 1, [(0, 0, ("話者甲" + body).encode("cp932"))])]))
                self.assertEqual([e.source for e in entries], ["話者甲", body])

    def test_contiguous_word_fragments_do_not_invent_a_line_break(self):
        doc = self.parse([(77, 3, [(0, 0, "話者乙「".encode("cp932"))]),
                          (77, 3, [(0, 0, "1……」".encode("cp932"))]),
                          (53, 3, [(0, 0, (999999, 999999))])])
        entries = dis.extract_text_entries(doc)
        self.assertEqual([e.source for e in entries], ["話者乙", "「1……」"])
        self.assertTrue(doc.arguments[-1].is_immediate)

    def test_choice_literals_exclude_empty_values_and_expressions(self):
        doc = self.parse([(24, 1, [(0, 3, literal("es.Select")),
                                   (17, 3, literal("校庭へ")), (18, 3, b"M'' "),
                                   (19, 3, b'H$00001 M"text" + ')])])
        self.assertEqual([(e.tag, e.source) for e in dis.extract_text_entries(doc)], [("choice", "校庭へ")])

    def test_go_opaque_slot_is_not_treated_as_a_pool_reference(self):
        doc = self.parse([(23, 2, [(0, 3, literal("label")), (1, 0xFFFFFFFE, (0xFFFFFFFF, 0xFFFFFFFF))])])
        self.assertTrue(doc.arguments[1].is_immediate)
        self.assertEqual(asm.serialize(doc, {}), doc.raw)
        self.assertIn("readonly", dis.render_asm(doc))

    def test_plaintext_ciphertext_and_zero_edit_rebuild(self):
        for encrypted in [False, True]:
            with self.subTest(encrypted=encrypted):
                doc = self.parse([(77, 1, [(0, 0, b"text")])], encrypted=encrypted)
                self.assertEqual(doc.encrypted, encrypted)
                self.assertEqual(asm.serialize(doc, {}), doc.raw)
                entries = dis.extract_text_entries(doc)
                first = dis.render_texts(doc, entries)
                self.assertEqual(first, dis.render_texts(doc))
                self.assertEqual(doc.shape_counts["message-single-part"], 1)
                self.assertFalse(asm.diff_texts(first, first, "scene.txt"))

    def edits(self, doc, values):
        entries = dis.extract_text_entries(doc)
        edits = {entry.idx: asm.TextEdit(entry.idx, entry.tag, entry.source, values[entry.idx])
                 for entry in entries if entry.idx in values}
        return asm.build_replacements(doc, entries, edits, "cp932", doc.name)[0]

    def rebuilt(self, doc, replacements):
        output = asm.serialize(doc, replacements)
        report = asm.verify(doc, output, replacements, expect_identical=not replacements)
        return dis.parse(doc.path, output), report

    def test_equal_long_and_short_edits_preserve_pool_control_fields_and_flags(self):
        for encrypted in [False, True]:
            for value in ["TEXT", "a much longer translation", "x"]:
                with self.subTest(encrypted=encrypted, value=value):
                    doc = self.parse([(77, 1, [(0, 0x100, b"text")]),
                                      (25, 2, [(0, 0, (1234, 0))]),
                                      (77, 3, [(0, 0, b"tail")])], encrypted=encrypted)
                    replacements = self.edits(doc, {1: value})
                    new, report = self.rebuilt(doc, replacements)
                    self.assertEqual([e.source for e in dis.extract_text_entries(new)], [value, "tail"])
                    self.assertEqual(new.arg_data, doc.arg_data + value.encode("cp932"))
                    self.assertEqual(new.arguments[1:], doc.arguments[1:])
                    self.assertEqual(new.arguments[0].value_flags, 0x100)
                    self.assertEqual(report["strategy"], "pointer-rewrite")
                    self.assertEqual(report["byte_coverage"], 1.0)
                    self.assertGreaterEqual(report["preserved_value_collisions"], 1)

    def test_name_and_body_rejoin_without_modern_brackets(self):
        doc = self.parse([(77, 1, [(0, 0, "話者甲「こんにちは」".encode("cp932"))])])
        for values, expected in [({2: "「長い台詞に変更した」"}, "話者甲「長い台詞に変更した」"),
                                 ({1: "話者乙", 2: "「短い」"}, "話者乙「短い」")]:
            with self.subTest(values=values):
                replacements = self.edits(doc, values)
                asm._validate_legacy_bindings(doc, dis.extract_text_entries(doc), replacements, "cp932")
                new, _ = self.rebuilt(doc, replacements)
                self.assertEqual(new.blob(new.arguments[0]).decode("cp932"), expected)

    def test_unknown_name_or_removed_opener_is_refused(self):
        doc = self.parse([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        for values in [{1: "未登録名"}, {2: "台詞"}]:
            with self.subTest(values=values), self.assertRaises(asm.ImportError_) as caught:
                self.edits(doc, values)
            self.assertEqual(caught.exception.code, "NAME_BINDING")

    def test_name_lookup_bytes_survive_a_different_target_encoding(self):
        doc = self.parse([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        entries = dis.extract_text_entries(doc)
        replacement = asm.TextEdit(2, "msg", entries[1].source, "「译文」")
        replacements, _ = asm.build_replacements(doc, entries, {2: replacement}, "gbk", doc.name)
        self.assertEqual(replacements[0], "話者甲".encode("cp932") + "「译文」".encode("gbk"))

    def test_scene_lookup_does_not_depend_on_display_name_encoding(self):
        table = dis.parse(self.table_path)
        entries = dis.extract_text_entries(table)
        edit = asm.TextEdit(1, "name", entries[0].source, "译")
        replacements, _ = asm.build_replacements(table, entries, {1: edit}, "gbk", table.name)
        self.table_path.write_bytes(asm.serialize(table, replacements))
        scene = self.parse([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        self.assertEqual([e.source for e in dis.extract_text_entries(scene)], ["話者甲", "「台詞」"])

    def test_multifragment_name_body_edits_and_shortening(self):
        doc = self.parse([(77, 3, [(0, 0, "話者乙「".encode("cp932"))]),
                          (77, 3, [(0, 0, "1……」".encode("cp932"))]), (53, 3, [])])
        for target in ["「変長の台詞12345」", "「短」"]:
            with self.subTest(target=target):
                replacements = self.edits(doc, {2: target})
                new, _ = self.rebuilt(doc, replacements)
                self.assertEqual([e.source for e in dis.extract_text_entries(new)], ["話者乙", target])
                self.assertEqual(len(replacements), 2)

    def test_short_multifragment_text_can_leave_an_empty_word(self):
        doc = self.parse([(77, 1, [(0, 0, b"first")]), (77, 1, [(0, 0, b"second")])])
        replacements = self.edits(doc, {1: "x"})
        new, _ = self.rebuilt(doc, replacements)
        self.assertEqual([e.source for e in dis.extract_text_entries(new)], ["x"])
        self.assertEqual(new.arguments[1].length, 0)

    def test_display_name_edit_reparses_and_protects_matching_keys(self):
        doc = dis.parse(self.table_path)
        replacements = self.edits(doc, {1: "表示名を長くした"})
        new, _ = self.rebuilt(doc, replacements)
        self.table_path.write_bytes(new.raw)
        self.assertEqual([e.source for e in dis.extract_text_entries(dis.parse(self.table_path))],
                         ["表示名を長くした", "話者乙"])
        scene = self.parse([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        self.assertEqual(dis.extract_text_entries(scene)[0].source, "話者甲")
        # Matching-key changes are not an allowed derivative of this table.
        corrupted = asm.serialize(doc, {1: literal("別のキー")})
        self.table_path.write_bytes(corrupted)
        with self.assertRaisesRegex(dis.DisassemblyError, "unsupported name table"):
            dis.extract_text_entries(dis.parse(self.table_path))

    def test_old_single_quote_syntax_and_trailing_spaces_are_retained(self):
        doc = self.parse([(24, 1, [(0, 3, literal("es.Select")),
                                   (17, 3, b"M'old'   ")])])
        replacements = self.edits(doc, {1: "long new choice"})
        new, _ = self.rebuilt(doc, replacements)
        self.assertEqual(new.blob(new.arguments[1]), b"M'long new choice'   ")
        self.assertEqual(dis.extract_text_entries(new)[0].source, "long new choice")
        with self.assertRaises(asm.ImportError_) as caught:
            self.edits(doc, {1: "can't"})
        self.assertEqual(caught.exception.code, "LITERAL_DELIMITER")

    def test_asm_and_text_use_the_same_payload_rules(self):
        doc = self.parse([(77, 1, [(0, 0, b"text")]),
                          (24, 2, [(0, 3, literal("es.Select")), (17, 3, literal("old"))])])
        text = self.edits(doc, {1: "changed", 2: "new choice"})
        asm_edits = asm._asm_string_edits_to_replacements(doc, {0: "changed", 2: '"new choice"'}, "cp932")
        self.assertEqual(text, asm_edits)
        self.rebuilt(doc, asm_edits)
        with self.assertRaises(asm.ImportError_) as caught:
            asm._asm_string_edits_to_replacements(doc, {1: '"another callee"'}, "cp932")
        self.assertEqual(caught.exception.code, "UNEDITABLE_ARGUMENT")

    def test_private_copies_preserve_shared_ranges_and_nested_aliases(self):
        doc = self.parse([(77, 1, [(0, 0, b"abcdef")]), (53, 1, []),
                          (77, 2, [(0, 0, (6, 0))]), (53, 2, []),
                          (77, 3, [(0, 0, (2, 2))])])
        new, report = self.rebuilt(doc, {0: b"a longer private copy"})
        self.assertEqual(new.blob(new.arguments[1]), b"abcdef")
        self.assertEqual(new.blob(new.arguments[2]), b"cd")
        self.assertEqual(report["relocations"][0]["policy"], "private-copy-and-redirect")

    def test_verifier_rejects_unedited_site_pool_code_and_target_corruption(self):
        doc = self.parse([(77, 1, [(0, 0, b"text")]), (53, 1, [(0, 0, (4, 0))]),
                          (77, 2, [(0, 0, b"tail")])], encrypted=False)
        output = asm.serialize(doc, {0: b"longer"})
        pool_start = doc.section_offsets["arg_data"][0]
        for offset in [doc.arguments[1].site_offset, pool_start, doc.instructions[0].byte_offset + 2,
                       doc.arguments[2].site_offset + 4, len(output) - 1]:
            bad = bytearray(output)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises((asm.RepackError, dis.DisassemblyError)):
                asm.verify(doc, bytes(bad), {0: b"longer"}, expect_identical=False)

    def test_encoding_and_source_anchor_fail_before_commit(self):
        doc = self.parse([(77, 1, [(0, 0, b"text")])])
        with self.assertRaises(asm.ImportError_) as caught:
            self.edits(doc, {1: "😀"})
        self.assertEqual(caught.exception.code, "ENCODING_UNREPRESENTABLE")
        with self.assertRaises(asm.ImportError_) as caught:
            self.edits(doc, {1: "x" * (doc.profile["max_message_bytes"] + 1)})
        self.assertEqual(caught.exception.code, "LENGTH_OVERFLOW")
        fresh = dis.render_texts(doc)
        for wrong in [fresh.replace("○00000001○msg○text", "○00000001○msg○edited"),
                      fresh.replace("●00000001●msg●text", "●00000001●msg●")]:
            with self.assertRaises(asm.ImportError_):
                asm.diff_texts(fresh, wrong, "scene.txt")
        with self.assertRaises(asm.ImportError_) as caught:
            asm.diff_texts(fresh, fresh.replace("src_id=scene.ybn", "src_id=other.ybn"), "scene.txt")
        self.assertEqual(caught.exception.code, "SRC_ID")

    def test_driver_writes_only_a_verified_separate_output(self):
        source = self.root / "scene.ybn"
        source.write_bytes(legacy_file([(77, 1, [(0, 0, b"text")])]))
        doc = dis.parse(source)
        text_root = self.root / "translation"
        (text_root / "texts").mkdir(parents=True)
        text_path = text_root / "texts" / "scene.ybn.txt"
        user = dis.render_texts(doc).replace("●00000001●msg●text", "●00000001●msg●longer text44444")
        text_path.write_text(user, "utf-8-sig")
        output_root = self.root / "rebuilt"
        result = asm.repack(source, text_root, output_root)
        self.assertFalse(result["failures"])
        self.assertEqual(result["changed_entries"], 1)
        self.assertEqual(dis.extract_text_entries(dis.parse(source, (output_root / source.name).read_bytes()))[0].source,
                         "longer text44444")
        self.assertEqual(source.read_bytes(), doc.raw)
        self.assertEqual(text_path.read_text("utf-8-sig"), user)
        with self.assertRaisesRegex(asm.RepackError, "SOURCE_OVERWRITE"):
            asm.repack(source, text_root, self.root)

    def test_driver_merges_equal_surfaces_and_refuses_conflicts(self):
        source = self.root / "scene.ybn"
        source.write_bytes(legacy_file([(77, 1, [(0, 0, b"text")])]))
        doc = dis.parse(source)
        projection = self.root / "translation"
        (projection / "texts").mkdir(parents=True)
        (projection / "asm").mkdir()
        (projection / "texts" / "scene.ybn.txt").write_text(
            dis.render_texts(doc).replace("●00000001●msg●text", "●00000001●msg●changed"), "utf-8-sig")
        listing = dis.render_asm(doc)
        asm_path = projection / "asm" / "scene.ybn.asm.txt"
        asm_path.write_text(listing.replace(".string text", ".string changed"), "utf-8")
        merged = asm.repack(source, projection, self.root / "merged")
        self.assertFalse(merged["failures"])
        asm_path.write_text(listing.replace(".string text", ".string different"), "utf-8")
        refused = asm.repack(source, projection, self.root / "refused")
        self.assertEqual(len(refused["failures"]), 1)
        self.assertIn("edited differently", refused["failures"][0]["error"])
        self.assertFalse((self.root / "refused" / "scene.ybn").exists())

    def test_name_table_definitions_are_exported_and_hash_is_bound(self):
        entries = dis.extract_text_entries(dis.parse(self.table_path))
        self.assertEqual([(e.tag, e.source) for e in entries], [("name", "話者甲"), ("name", "話者乙")])
        self.table_path.write_bytes(self.table_path.read_bytes() + b"!")
        with self.assertRaisesRegex(dis.DisassemblyError, "unsupported name table"):
            dis.extract_text_entries(self.parse([(77, 1, [(0, 0, b"text")])]))

    def export_edits(self, source, values, *, encoding="cp932", projection=None):
        projection = projection or self.root / "translation"
        entries = dis.extract_text_entries(dis.parse(source))
        user = dis.render_texts(dis.parse(source), entries, encoding)
        for entry in entries:
            if entry.idx in values:
                user = user.replace(f"●{entry.idx:08d}●{entry.tag}●{entry.source}\n",
                                    f"●{entry.idx:08d}●{entry.tag}●{values[entry.idx]}\n")
        path = dis.mirror_path(source, self.root, projection / "texts", ".txt")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(user, "utf-8-sig")
        return projection

    def append_name_definition(self, key, display):
        doc = dis.parse(self.table_path)
        instructions = [(i.opcode, i.line, [(a.slot, a.meta_class | a.value_flags, doc.blob(a))
                                          for a in doc.args_of(i)]) for i in doc.instructions]
        instructions += [
            (34, 5, [(0, 3, b"H$01094 ( H@01313 ) "), (0, 3, literal(key))]),
            (34, 6, [(0, 3, b"H$01095 ( H@01313 ) "), (0, 3, literal(display))]),
        ]
        raw = legacy_file(instructions)
        self.table_path.write_bytes(raw)
        spec = dis.DIALECT["legacy_profiles"][201]["speaker_table"]
        spec["sha256"] = hashlib.sha256(raw).hexdigest()
        table = dis.parse(self.table_path)
        spec["original_pool_size"] = len(table.arg_data)
        spec["protected_sha256"] = dis.legacy_name_table_fingerprint(table)

    def test_batch_accepts_translated_speaker_with_verified_name_table(self):
        # Sort the scene before its table to exercise the batch dependency.
        scene = self.root / "a_scene.ybn"
        raw = legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        scene.write_bytes(raw)
        original_table = self.table_path.read_bytes()
        projection = self.export_edits(scene, {1: "人物甲", 2: "「翻訳した台詞」"})
        self.export_edits(self.table_path, {1: "人物甲"})
        text_before = {p: p.read_bytes() for p in projection.rglob("*.txt")}
        output = self.root / "rebuilt"
        result = asm.repack(self.root, projection, output)
        self.assertFalse(result["failures"], result["failures"])
        rebuilt = dis.parse(output / scene.name)
        self.assertEqual(rebuilt.blob(rebuilt.arguments[0]).decode("cp932"), "話者甲「翻訳した台詞」")
        names = dis.extract_text_entries(dis.parse(output / self.table_path.name))
        self.assertEqual(names[0].source, "人物甲")
        self.assertEqual(result["name_alias_entries"], 1)
        self.assertEqual(scene.read_bytes(), raw)
        self.assertEqual(self.table_path.read_bytes(), original_table)
        self.assertTrue(all(p.read_bytes() == data for p, data in text_before.items()))

    def test_batch_translated_name_only_keeps_matching_key_and_dry_run_writes_nothing(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "人物甲"})
        self.export_edits(self.table_path, {1: "人物甲"})
        output = self.root / "preview"
        result = asm.repack(self.root, projection, output, dry_run=True)
        self.assertFalse(result["failures"], result["failures"])
        self.assertEqual(result["name_alias_entries"], 1)
        self.assertEqual(result["files_changed"], 1)
        self.assertFalse(output.exists())

    def test_batch_resolves_masked_name_without_revealing_identity(self):
        self.append_name_definition("？話者甲", "？")
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "？話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "？人物甲", 2: "「翻訳」"})
        self.export_edits(self.table_path, {1: "人物甲"})
        output = self.root / "rebuilt"
        result = asm.repack(self.root, projection, output)
        self.assertFalse(result["failures"], result["failures"])
        rebuilt = dis.parse(output / scene.name)
        self.assertEqual(rebuilt.blob(rebuilt.arguments[0]).decode("cp932"), "？話者甲「翻訳」")
        names = dis.extract_text_entries(dis.parse(output / self.table_path.name))
        self.assertEqual([e.source for e in names], ["人物甲", "話者乙", "？"])

    def test_batch_refuses_scene_alias_missing_from_table(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "別の訳名"})
        self.export_edits(self.table_path, {1: "人物甲"})
        result = asm.repack(self.root, projection, self.root / "rebuilt")
        failures = {f["file"]: f["error"] for f in result["failures"]}
        self.assertIn("NAME_BINDING", failures[scene.name])
        self.assertFalse((self.root / "rebuilt" / scene.name).exists())

    def test_single_scene_cannot_use_an_unbuilt_name_table_translation(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "人物甲"})
        self.export_edits(self.table_path, {1: "人物甲"})
        result = asm.repack(scene, projection, self.root / "rebuilt")
        self.assertEqual(len(result["failures"]), 1)
        self.assertIn("NAME_BINDING", result["failures"][0]["error"])

    def test_batch_refuses_translation_that_also_switches_registered_speaker(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "話者乙"})
        self.export_edits(self.table_path, {1: "話者乙"})
        result = asm.repack(self.root, projection, self.root / "rebuilt")
        failures = {f["file"]: f["error"] for f in result["failures"]}
        self.assertIn("NAME_BINDING", failures[scene.name])
        self.assertIn("ambiguous", failures[scene.name])

    def test_batch_alias_keeps_original_lookup_bytes_with_gbk_translations(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "译名甲", 2: "「译文」"}, encoding="gbk")
        self.export_edits(self.table_path, {1: "译名甲"}, encoding="gbk")
        output = self.root / "rebuilt"
        result = asm.repack(self.root, projection, output, target_encoding="gbk")
        self.assertFalse(result["failures"], result["failures"])
        rebuilt = dis.parse(output / scene.name)
        self.assertEqual(rebuilt.blob(rebuilt.arguments[0]),
                         "話者甲".encode("cp932") + "「译文」".encode("gbk"))
        table = dis.parse(output / self.table_path.name)
        self.assertEqual(table.blob(table.arguments[3]), b'M"' + "译名甲".encode("gbk") + b'" ')

    def test_duplicate_matching_keys_require_consistent_display_translations(self):
        self.append_name_definition("話者甲", "話者甲")
        projection = self.export_edits(self.table_path, {1: "人物甲", 3: "別の訳名"})
        output = self.root / "rebuilt"
        result = asm.repack(self.table_path, projection, output)
        self.assertEqual(len(result["failures"]), 1)
        self.assertIn("conflicting display-name", result["failures"][0]["error"])
        self.assertFalse((output / self.table_path.name).exists())
        self.export_edits(self.table_path, {1: "人物甲", 3: "人物甲"})
        result = asm.repack(self.table_path, projection, output)
        self.assertFalse(result["failures"], result["failures"])

    def test_failed_name_table_cannot_authorize_scene_aliases(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "人物甲"})
        self.export_edits(self.table_path, {1: "人物甲"})
        table_text = projection / "texts" / (self.table_path.name + ".txt")
        table_text.write_text(table_text.read_text("utf-8-sig").replace(
            "○00000001○name○話者甲", "○00000001○name○別の原文"), "utf-8-sig")
        result = asm.repack(self.root, projection, self.root / "rebuilt")
        failures = {f["file"]: f["error"] for f in result["failures"]}
        self.assertIn("SOURCE_ANCHOR", failures[self.table_path.name])
        self.assertIn("NAME_BINDING", failures[scene.name])
        self.assertFalse((self.root / "rebuilt" / scene.name).exists())

    def test_name_table_asm_edits_supply_the_same_verified_aliases(self):
        scene = self.root / "scene.ybn"
        scene.write_bytes(legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])]))
        projection = self.export_edits(scene, {1: "人物甲"})
        listing = dis.render_asm(dis.parse(self.table_path))
        # The first occurrence is the matching key, the second its display.
        key_line = '.string "話者甲"'
        before, _, after = listing.partition(key_line)
        after = after.replace(key_line, '.string "人物甲"', 1)
        asm_path = projection / "asm" / (self.table_path.name + ".asm.txt")
        asm_path.parent.mkdir(parents=True)
        asm_path.write_text(before + key_line + after, "utf-8")
        result = asm.repack(self.root, projection, self.root / "rebuilt")
        self.assertFalse(result["failures"], result["failures"])
        self.assertEqual(result["name_alias_entries"], 1)

    def test_aliases_are_scoped_to_the_source_name_table_directory(self):
        scene_raw = legacy_file([(77, 1, [(0, 0, "話者甲「台詞」".encode("cp932"))])])
        first = self.root / "scene.ybn"
        second = self.root / "other" / "scene.ybn"
        second.parent.mkdir()
        first.write_bytes(scene_raw)
        second.write_bytes(scene_raw)
        (second.parent / self.table_path.name).write_bytes(self.table_path.read_bytes())
        projection = self.export_edits(first, {1: "人物甲"})
        self.export_edits(second, {1: "人物甲"})
        self.export_edits(self.table_path, {1: "人物甲"})
        output = self.root / "rebuilt"
        result = asm.repack(self.root, projection, output)
        self.assertEqual(len(result["failures"]), 1)
        self.assertIn("NAME_BINDING", result["failures"][0]["error"])
        self.assertTrue((output / first.name).is_file())
        self.assertFalse((output / "other" / second.name).exists())

    def test_corrupt_headers_and_pool_ranges_are_failures(self):
        valid = legacy_file([(77, 1, [(0, 0, b"text")])], encrypted=False)
        corruptions = [valid[:12], valid[:-1], valid[:16] + struct.pack("<I", 999) + valid[20:],
                       legacy_file([(77, 1, [(0, 0, (100, 0))])], encrypted=False)]
        for data in corruptions:
            with self.subTest(data=data), self.assertRaises(dis.DisassemblyError) as caught:
                dis.parse(self.root / "bad.ybn", data)
            self.assertNotIsInstance(caught.exception, dis.NotAScriptError)

    def test_ambiguous_cipher_and_compound_string_are_rejected(self):
        with self.assertRaisesRegex(dis.DisassemblyError, "ambiguous"):
            self.parse([])
        profile = dis.DIALECT["legacy_profiles"][201]
        self.assertIsNone(dis.string_token(b'M"first" M"second" + ', profile))
        self.assertIsNotNone(dis.string_token(b"M'' ", profile))

    def test_identical_sources_have_distinct_projection_source_ids(self):
        doc = self.parse([(77, 1, [(0, 0, b"text")])])
        first = dis.render_texts(doc).splitlines()[0]
        other = dis.parse(self.root / "other.ybn", doc.raw)
        second = dis.render_texts(other).splitlines()[0]
        self.assertIn("src_id=scene.ybn", first)
        self.assertIn("src_id=other.ybn", second)
        self.assertNotEqual(first, second)


class ModernRegressionTests(unittest.TestCase):
    def test_v300_and_v553_keep_token_and_cipher_formats(self):
        table = dis.CommandTable(tuple(dis.Command(i, name, ()) for i, name in
                                       enumerate(["WORD", "RETURNCODE", "GOSUB"])), "fixture")
        message = "【話者甲】「台詞」".encode("cp932")
        values = [message]
        for text in ["es.SEL.SET", "選択肢"]:
            body = b'"' + text.encode("cp932") + b'"'
            values.append(b"M" + struct.pack("<H", len(body)) + body)
        pool = b"".join(values)
        args = b""
        offset = 0
        for index, value in enumerate(values):
            meta = 0 if index == 0 else (3 << 16) | (index - 1)
            args += struct.pack("<3I", meta, len(value), offset)
            offset += len(value)
        sections = [bytes([0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 0, 0]), args, pool, struct.pack("<3I", 1, 1, 2)]
        for version in [300, 553]:
            for encrypted in [False, True]:
                with self.subTest(version=version, encrypted=encrypted):
                    head = struct.pack("<8I", int.from_bytes(b"YSTB", "little"), version, 3,
                                       *(len(s) for s in sections), 0)
                    key = b"\xD3\x6F\xAC\x96"
                    payload = b"".join(bytes(b ^ key[i % 4] for i, b in enumerate(s))
                                       if encrypted else s for s in sections)
                    doc = dis.parse(pathlib.Path("fixture.ybn"), head + payload, command_table=table)
                    self.assertEqual([(e.tag, e.source) for e in dis.extract_text_entries(doc)],
                                     [("name", "話者甲"), ("msg", "「台詞」"), ("choice", "選択肢")])
                    self.assertEqual(asm.serialize(doc, {}), doc.raw)


if __name__ == "__main__":
    unittest.main()
