"""本批 Lucifen SOB 方言；数值来源见 vm_analysis.md。"""

TOOL_VERSION = "2.4.2"
DIALECT_ID = "lucifen-oretsuba-chs-3.1"
MAGICS = (b"SOB0", b"SOB1", b"SOB2")
GLOBAL_MAGIC = "SOB1"
LIBRARY_MAGIC = "SOB2"
RELOCATION_KINDS = ("G", "N", "T", "LIB", "LOCAL")
CELL_SIZE = 4
ENDIANNESS = "little"
SWITCH_END = 0xFFFFFFFF
MESSAGE_NATIVE = 0x1CE
CHOICE_NATIVE = 0x1EB
CHOICE_HEADER_SIZE = 5
CHOICE_ENTRY_PREFIX_SIZE = 2
CHOICE_ENTRY_MAX = 255
MESSAGE_PREFIX_SIZE = 3
MESSAGE_PREFIX = b"\0"
MESSAGE_SUFFIX = b"$"
STRING_TERMINATOR = b"\0"
SOURCE_ENCODING = "gbk"
CONTROL_PATTERN = r"<[^>]*>|\[[^\]]*\]|@[0-9]+|[$&\\]"
SPEAKER_PATTERN = r"^#(?P<speaker>[^\\$]*)(?:\\(?P<voice>[^$]*))?\$&"
SPEAKER_LAYOUTS = (
    ("speaker-header", SPEAKER_PATTERN),
    # 这两个源内变体保留原分隔字节，不把异常的语音头修正为另一个值。
    ("fullwidth-header", r"^#(?P<speaker>[^\\$]*)\\(?P<voice>[^＄$]*)＄＆"),
    ("ampersand-header", r"^#(?P<speaker>[^\\$&]*)&(?=[「『（〈《【“\"])"),
)
HOST_SHA256 = "ddc4e6f82e24b3af0e8467c91cfbabbfeb37e17ed22a6856ad3d1ab367cd0a8e"
HOST_DISPATCH_VA = 0x433B54
HOST_INTERPRETER_VA = 0x433650

# 公开资料给出命名，本地分发表及处理函数独立核对参数读取与 PC 步进。
OPCODE_ROWS = (
    ("end", (), 0x433B43), ("ret", (), 0x433687),
    ("retv", ("value",), 0x4336A1), ("getret", ("destination",), 0x4336C1),
    ("call", ("target",), 0x4336D2),
    ("native", ("function", "arguments", "destination"), 0x4336EC),
    ("jmp", ("target",), 0x433716), ("switch", ("index",), 0x433720),
    ("push", ("value",), 0x43372E), ("pushm", ("address",), 0x43374A),
    ("pop", ("destination",), 0x433753), ("spadd", ("bytes",), 0x433771),
    ("spsub", ("bytes",), 0x433786),
    ("add", ("left", "right", "destination"), 0x43379B),
    ("sub", ("left", "right", "destination"), 0x4337B4),
    ("mul", ("left", "right", "destination"), 0x4337CD),
    ("div", ("left", "right", "destination"), 0x4337E5),
    ("rem", ("left", "right", "destination"), 0x4337FD),
    ("mod", ("left", "right", "destination"), 0x433815),
    ("and", ("left", "right", "destination"), 0x43383B),
    ("or", ("left", "right", "destination"), 0x433854),
    ("xor", ("left", "right", "destination"), 0x43386D),
    ("not", ("value", "destination"), 0x433886),
    ("lnot", ("value", "destination"), 0x43389D),
    ("sar", ("value", "bits", "destination"), 0x4338B9),
    ("shl", ("value", "bits", "destination"), 0x4338D2),
    ("incm", ("address",), 0x4338EB), ("decm", ("address",), 0x4338FF),
    ("incs", ("stack_offset",), 0x433913), ("decs", ("stack_offset",), 0x43392C),
    ("jz", ("value", "target"), 0x433945),
    ("movi", ("value", "destination"), 0x433965),
    ("movm", ("address", "destination"), 0x43397A),
    ("movmi", ("value", "indirect_destination"), 0x433991),
    ("movsi", ("value", "stack_offset"), 0x4339A8),
    ("movsm", ("stack_offset", "destination"), 0x4339FE),
    ("movms", ("address", "stack_offset"), 0x4339C2),
    ("movss", ("source_stack_offset", "destination_stack_offset"), 0x4339DE),
    ("movsd", ("stack_offset", "destination"), 0x433A1A),
    ("movmd", ("address", "destination"), 0x433A38),
    ("lea", ("stack_offset", "destination"), 0x433A51),
    ("lt", ("left", "right", "destination"), 0x433A6B),
    ("le", ("left", "right", "destination"), 0x433A8E),
    ("gt", ("left", "right", "destination"), 0x433AB1),
    ("ge", ("left", "right", "destination"), 0x433AD0),
    ("eq", ("left", "right", "destination"), 0x433AEF),
    ("ne", ("left", "right", "destination"), 0x433B0E),
)
OPCODES = {
    number: {"mnemonic": name, "operands": operands,
             "length": CELL_SIZE * (1 + len(operands)), "host_va": host,
             "evidence_refs": ["EV_HOST_DISPATCH", "EV_REFERENCE_VM"],
             "confidence": "derived", "variant": "u32-le"}
    for number, (name, operands, host) in enumerate(OPCODE_ROWS)
}
BY_NAME = {spec["mnemonic"]: number for number, spec in OPCODES.items()}
BRANCH_OPERANDS = {BY_NAME["call"]: 0, BY_NAME["jmp"]: 0, BY_NAME["jz"]: 1}
FORMATS = {"header_size": 8, "variable_descriptor_size": 10,
           "relocation_entry_size": 8, "fixup_entry_size": 8,
           "evidence_refs": ["EV_CONTAINER", "EV_GLOBALS"]}
