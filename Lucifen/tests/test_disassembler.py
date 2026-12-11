import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import disassembler as dis
import opcodelist as dialect


def script(words, data=b"", relocations=None, magic=b"SOB0"):
    relocations = relocations or {}
    header = bytearray()
    for kind in dialect.RELOCATION_KINDS:
        table = relocations.get(kind, [])
        header.extend(struct.pack("<I", len(table)))
        for entry in table:
            header.extend(struct.pack("<II", *entry))
    header.extend(struct.pack("<I", 0))
    code = struct.pack("<" + "I" * len(words), *words)
    return (magic + struct.pack("<I", len(header)) + header +
            struct.pack("<II", len(code), len(code) + len(data)) + code + data)


def analyze(data, relative="test.sob"):
    sob = dis.Sob(data, relative)
    return sob, dis.analyze(sob, set(), 0, 0)


class BoundaryTests(unittest.TestCase):
    def test_unknown_opcode_preserves_tail_without_inventing_instructions(self):
        sob, (code, _, _, cert, assembly, _) = analyze(script([0, 999, 8, 123]))
        self.assertEqual([instruction.opcode for instruction in code.instructions], [0])
        self.assertEqual(code.blocked["offset"], 4)
        self.assertEqual(cert["tier_coverage"]["T1"], 12)
        self.assertEqual(cert["tier_coverage"]["T3"], 4)
        self.assertIn(b".word 999", assembly)
        self.assertEqual(cert["source_sha256"], hashlib.sha256(sob.data).hexdigest())

    def test_truncated_known_instruction_is_rejected(self):
        with self.assertRaisesRegex(dis.SobError, "INSTRUCTION_TRUNCATED"):
            analyze(script([8]))

    def test_switch_data_has_separate_ownership_and_symbolic_target(self):
        # 12 字节表结束后为 ret；编译基址由 LOCAL 站点独立确定。
        data = script([7, 0, 116, 0xFFFFFFFF, 1], relocations={"LOCAL": [(8, 16)]})
        _, (code, _, _, cert, assembly, _) = analyze(data)
        self.assertEqual([instruction.offset for instruction in code.instructions], [0, 16])
        self.assertEqual(cert["tier_coverage"]["T3"], 12)
        self.assertEqual(sum(region["end"] - region["start"] for region in cert["intervals"]
                             if region["kind"] == "switch-table"), 8)
        self.assertIn(b".case 0, loc_00000010", assembly)
        self.assertIn(b"\n\nloc_00000010:", assembly)

    def test_unterminated_switch_cannot_be_claimed_decoded(self):
        with self.assertRaisesRegex(dis.SobError, "SWITCH_TERMINATOR"):
            analyze(script([7, 0, 16, 1], relocations={"LOCAL": [(8, 12)]}))

    def test_branch_into_operand_is_rejected(self):
        with self.assertRaisesRegex(dis.SobError, "BRANCH_BOUNDARY"):
            analyze(script([6, 104, 1], relocations={"LOCAL": [(4, 4)]}))

    def test_duplicate_relocation_is_rejected(self):
        with self.assertRaisesRegex(dis.SobError, "DUPLICATE_SITE"):
            analyze(script([0], relocations={"N": [(0, 1), (0, 2)]}))

    def test_non_instruction_data_is_never_scanned_into_text(self):
        _, (_, messages, joins, cert, assembly, _) = analyze(script([1], b"\0\x01\0fake message$\0"))
        self.assertEqual(messages, {})
        self.assertEqual(joins, [])
        self.assertGreater(cert["tier_coverage"]["T0"], 0)
        self.assertIn(b".opaque", assembly)
        self.assertNotIn(b".string", assembly)

    def test_message_requires_native_and_relocated_argument(self):
        payload = "你好$".encode("gbk")
        data = script([8, 128, 5, 1, 0, 0, 1], b"\0\x01\0" + payload + b"\0",
                      {"LOCAL": [(4, 28)], "N": [(12, dialect.MESSAGE_NATIVE)]})
        _, (_, messages, joins, cert, assembly, _) = analyze(data)
        self.assertEqual(messages[28].payload, payload)
        self.assertEqual(joins[0]["site"], 4)
        self.assertEqual(cert["tag_source_counts"]["anchor"], 1)
        self.assertIn("你好$".encode(), assembly)
        self.assertIn(b"sid=", assembly)

    def test_undecodable_bytes_and_literal_token_are_distinct(self):
        display, count = dis.display_bytes(b"{{00}}\x81", "gbk")
        self.assertEqual(display, "{{LBRACE}}{{LBRACE}}00}}{{81}}")
        self.assertEqual(count, 1)
        self.assertEqual(dis.restore_display_bytes(display, "gbk"), b"{{00}}\x81")
        display, count = dis.display_bytes("/　\\x41".encode("gbk"), "gbk")
        self.assertEqual(display, "/　\\x41")
        self.assertEqual(count, 0)

    def test_identity_does_not_merge_same_bytes_at_different_paths(self):
        data = script([1])
        a, result_a = analyze(data, "a/test.sob")
        b, result_b = analyze(data, "b/test.sob")
        self.assertNotEqual(a.src_id, b.src_id)
        self.assertEqual(result_a[3]["source_sha256"], result_b[3]["source_sha256"])
        self.assertEqual(result_a[4], analyze(data, "a/test.sob")[1][4])

    def test_broken_image_size_is_rejected(self):
        with self.assertRaisesRegex(dis.SobError, "IMAGE_SIZE"):
            analyze(script([1]) + b"\0")

    def test_batch_publication_verify_and_changed_source_rejection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "脚本・中文"
            source.mkdir()
            (source / "scene.sob").write_bytes(script([1]))
            (source / "lib.sob").write_bytes(script([1], magic=b"SOB2"))
            globals_data = (b"SOB1" + struct.pack("<I", 4) + bytes(4) +
                            struct.pack("<I", 1) + struct.pack("<BBII", 0, 0, 0, 4) +
                            struct.pack("<I", 0) + bytes(4))
            (source / "vars.sob").write_bytes(globals_data)
            output = root / "导出・中文"
            self.assertEqual(dis.run(source, output)["status"], "pass")
            self.assertEqual(dis.run(source, output, verify_only=True)["files"], 3)
            self.assertFalse(output.with_name("." + output.name + ".staging").exists())
            with self.assertRaisesRegex(dis.SobError, "OUTPUT_EXISTS"):
                dis.run(source, output)
            (source / "scene.sob").write_bytes(script([0, 1]))
            with self.assertRaisesRegex(dis.SobError, "BASELINE"):
                dis.run(source, output, verify_only=True)


if __name__ == "__main__":
    unittest.main()
