#!/usr/bin/env python3
"""SOB 双行文本导出与回封，两个按钮共用命令行核心。"""

import argparse
import codecs
import json
import os
import queue
import threading
import time
import traceback
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import assembler
import disassembler

ENCODINGS = ("gbk", "gb2312", "gb18030", "cp932", "shift_jis", "euc_jp", "iso2022_jp",
             "shift_jis_2004", "shift_jisx0213", "big5", "cp950", "big5hkscs", "cp949",
             "euc_kr", "johab", "utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be",
             "utf-32", "utf-32-le", "utf-32-be", "ascii", "iso8859-1", "cp1250", "cp1251", "cp1252")


def available_encodings():
    values = []
    for name in ENCODINGS:
        try:
            codecs.lookup(name)
            values.append(name)
        except LookupError:
            pass
    return values


def readable_error(error):
    detail = str(error)
    if any("\u4e00" <= character <= "\u9fff" for character in detail):
        return detail.split(": ", 1)[-1]
    code = getattr(error, "code", "")
    descriptions = {"INPUT": "找不到输入脚本，请重新选择 SCRIPT_CHS 文件夹。",
                    "OUTPUT": "输出必须放在源目录外，并与文本工程分开。",
                    "OUTPUT_EXISTS": "输出目录已存在，请另存到新目录。",
                    "CANCELLED": "已取消，源文件和已完成的输出均已保留。",
                    "CORPUS": "此批脚本缺少唯一的 SOB1 全局表或 SOB2 函数库。",
                    "SOURCE_CHANGED": "源文件发生变化，请重新导出文本。",
                    "BASELINE": "源文件与原有清单不一致，请检查输入目录。"}
    if isinstance(error, LookupError):
        return "编码名称无效，请输入 Python 支持的编码，例如 gbk 或 cp932。"
    if isinstance(error, PermissionError):
        return "文件无法访问，请检查目录权限或关闭占用它的程序。"
    return descriptions.get(code, "处理失败，请展开『详情』查看具体文件和原因。")


class SobWindow:
    def __init__(self, root, initial_input, initial_project=None, dragdrop=False):
        self.root = root
        self.dragdrop = dragdrop
        self.events = queue.Queue()
        self.cancel_event = threading.Event()
        self.busy = False
        self.path_update = False
        self.automatic = {"text": True, "edits": True, "rebuilt": True}
        self.scan_generation = 0
        self.progress_time = 0.0
        self.last_output = None
        self.log_lines = []
        self.source = tk.StringVar()
        self.text_output = tk.StringVar()
        self.edits = tk.StringVar()
        self.rebuilt = tk.StringVar()
        self.source_encoding = tk.StringVar(value="gbk")
        self.target_encoding = tk.StringVar(value="gbk")
        self.with_text = tk.BooleanVar(value=True)
        self.with_asm = tk.BooleanVar(value=False)
        self.with_ir = tk.BooleanVar(value=False)
        self.count = tk.StringVar(value="选择文件夹或单个 .sob 文件")
        self.status = tk.StringVar(value="准备就绪。只修改双行文本中的 ● 译文行。")
        self.progress_label = tk.StringVar(value="")
        self.detail_open = tk.BooleanVar(value=False)
        self.configure_style()
        self.build_layout()
        self.source.trace_add("write", self.input_changed)
        for name, variable in (("text", self.text_output), ("edits", self.edits), ("rebuilt", self.rebuilt)):
            variable.trace_add("write", lambda *_, key=name: self.output_changed(key))
        self.with_text.trace_add("write", lambda *_: self.refresh_buttons())
        self.with_asm.trace_add("write", lambda *_: self.refresh_buttons())
        self.source.set(str(initial_input))
        if initial_project:
            self.text_output.set(str(initial_project))
            self.path_update = True
            self.edits.set(str(initial_project))
            self.path_update = False
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(80, self.poll)

    def configure_style(self):
        self.root.title("SOB 文本工具 · SCRIPT_CHS")
        self.root.geometry("1000x765")
        self.root.minsize(860, 710)
        self.root.configure(bg="#f2f4f7")
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10), background="#f2f4f7", foreground="#172232")
        style.configure("Card.TFrame", background="#ffffff")
        style.configure("Card.TLabel", background="#ffffff")
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 21, "bold"))
        style.configure("Sub.TLabel", foreground="#5e6c7c")
        style.configure("CardTitle.TLabel", background="#ffffff", font=("Microsoft YaHei UI", 13, "bold"))
        style.configure("Card.TCheckbutton", background="#ffffff")
        style.configure("TEntry", padding=7, fieldbackground="#ffffff")
        style.configure("TCombobox", padding=5, fieldbackground="#ffffff")
        style.configure("TButton", padding=(12, 7))
        style.configure("Primary.TButton", padding=(24, 12), foreground="#ffffff", background="#245ec9",
                        font=("Microsoft YaHei UI", 11, "bold"), borderwidth=0)
        style.map("Primary.TButton", background=[("disabled", "#b9c5d6"), ("active", "#174dac")],
                  foreground=[("disabled", "#ffffff")])
        style.configure("Horizontal.TProgressbar", troughcolor="#e1e7ee", background="#245ec9", borderwidth=0)

    def build_layout(self):
        main = ttk.Frame(self.root, padding=(28, 20))
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        ttk.Label(main, text="SOB 文本工具", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(main, text="导出双行文本，编辑译文，再回封为脚本文件。", style="Sub.TLabel").grid(row=1, column=0, sticky="w", pady=(4, 16))

        source_card = ttk.Frame(main, style="Card.TFrame", padding=16)
        source_card.grid(row=2, column=0, sticky="ew")
        source_card.columnconfigure(0, weight=1)
        ttk.Label(source_card, text="游戏脚本文件夹", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Button(source_card, text="选择文件夹…", command=self.browse_source).grid(row=0, column=1, padx=(8, 0))
        ttk.Button(source_card, text="选择文件…", command=lambda: self.browse_source(single=True)).grid(row=0, column=2, padx=(8, 0))
        self.source_entry = ttk.Entry(source_card, textvariable=self.source)
        self.source_entry.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(10, 7))
        ttk.Label(source_card, textvariable=self.count, style="Card.TLabel").grid(row=2, column=0, sticky="w")
        dnd_label = "可将文件夹或文件拖入路径框" if self.dragdrop else "点击选择文件夹或文件（当前使用选择模式）"
        ttk.Label(source_card, text=dnd_label, style="Card.TLabel").grid(row=2, column=1, columnspan=2, sticky="e")
        if self.dragdrop:
            self.source_entry.drop_target_register("DND_Files")
            self.source_entry.dnd_bind("<<Drop>>", self.drop)

        encodings = ttk.Frame(main, padding=(2, 12))
        encodings.grid(row=3, column=0, sticky="ew")
        ttk.Label(encodings, text="原文编码").pack(side="left", padx=(0, 9))
        ttk.Combobox(encodings, textvariable=self.source_encoding, values=available_encodings(), width=18).pack(side="left")
        ttk.Label(encodings, text="译文编码").pack(side="left", padx=(26, 9))
        ttk.Combobox(encodings, textvariable=self.target_encoding, values=available_encodings(), width=18).pack(side="left")

        export_card = ttk.Frame(main, style="Card.TFrame", padding=16)
        export_card.grid(row=4, column=0, sticky="ew", pady=(0, 12))
        export_card.columnconfigure(1, weight=1)
        ttk.Label(export_card, text="输出文本", style="CardTitle.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        self.export_button = ttk.Button(export_card, text="输出文本", style="Primary.TButton", command=self.start_export)
        self.export_button.grid(row=0, column=3, rowspan=3, padx=(20, 0), sticky="ns")
        ttk.Label(export_card, text="到", style="Card.TLabel").grid(row=1, column=0, padx=(0, 10))
        ttk.Entry(export_card, textvariable=self.text_output).grid(row=1, column=1, sticky="ew", pady=10)
        ttk.Button(export_card, text="浏览…", command=lambda: self.browse_output(self.text_output)).grid(row=1, column=2, padx=(8, 0))
        options = ttk.Frame(export_card, style="Card.TFrame")
        options.grid(row=2, column=1, columnspan=2, sticky="w")
        ttk.Checkbutton(options, text="双行文本（翻译用）", variable=self.with_text, style="Card.TCheckbutton").pack(side="left")
        ttk.Checkbutton(options, text="ASM 清单（字符串可编辑）", variable=self.with_asm, style="Card.TCheckbutton").pack(side="left", padx=(18, 0))

        repack_card = ttk.Frame(main, style="Card.TFrame", padding=16)
        repack_card.grid(row=5, column=0, sticky="ew")
        repack_card.columnconfigure(1, weight=1)
        ttk.Label(repack_card, text="回封文本", style="CardTitle.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))
        self.repack_button = ttk.Button(repack_card, text="回封文本", style="Primary.TButton", command=self.start_preview)
        self.repack_button.grid(row=0, column=3, rowspan=3, padx=(20, 0), sticky="ns")
        for row, label, variable in ((1, "从", self.edits), (2, "到", self.rebuilt)):
            ttk.Label(repack_card, text=label, style="Card.TLabel").grid(row=row, column=0, padx=(0, 10))
            ttk.Entry(repack_card, textvariable=variable).grid(row=row, column=1, sticky="ew", pady=5)
            callback = self.browse_edits if row == 1 else lambda: self.browse_output(self.rebuilt)
            ttk.Button(repack_card, text="浏览…", command=callback).grid(row=row, column=2, padx=(8, 0))

        feedback = ttk.Frame(main, padding=(0, 16, 0, 8))
        feedback.grid(row=6, column=0, sticky="ew")
        feedback.columnconfigure(0, weight=1)
        self.progressbar = ttk.Progressbar(feedback, maximum=100)
        self.progressbar.grid(row=0, column=0, sticky="ew")
        ttk.Label(feedback, textvariable=self.progress_label, width=7, anchor="e").grid(row=0, column=1)
        ttk.Label(feedback, textvariable=self.status, wraplength=700).grid(row=1, column=0, sticky="w", pady=(8, 0))
        controls = ttk.Frame(feedback)
        controls.grid(row=1, column=1, sticky="e", pady=(8, 0))
        self.open_button = ttk.Button(controls, text="打开", command=self.open_output, state="disabled")
        self.open_button.pack(side="left")
        self.cancel_button = ttk.Button(controls, text="取消", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=(6, 0))

        ttk.Checkbutton(main, text="详情", variable=self.detail_open, command=self.toggle_details).grid(row=7, column=0, sticky="w")
        self.details_frame = ttk.Frame(main)
        self.details_frame.grid(row=8, column=0, sticky="nsew", pady=(5, 0))
        ttk.Checkbutton(self.details_frame, text="同时导出 IR（排查用）", variable=self.with_ir).pack(anchor="w")
        self.details = tk.Text(self.details_frame, height=8, wrap="word", relief="flat", bg="#e9edf3", fg="#334155",
                               font=("Consolas", 10), padx=10, pady=8, state="disabled")
        self.details.pack(fill="both", expand=True, pady=(4, 0))
        self.details_frame.grid_remove()
        main.rowconfigure(8, weight=1)
        self.append_log("ASM 当前允许修改已有字符串；指令和未知数据保留。回封前会列出修改预览。")

    def input_changed(self, *_):
        if self.path_update:
            return
        value = self.source.get().strip().strip('"')
        if not value:
            self.refresh_buttons()
            return
        path = Path(value)
        name = path.stem if path.suffix.lower() == ".sob" else path.name
        self.path_update = True
        if self.automatic["text"]:
            self.text_output.set(str(path.parent / (name + "_text")))
        if self.automatic["rebuilt"]:
            self.rebuilt.set(str(path.parent / (name + "_rebuilt")))
        if self.automatic["edits"]:
            self.edits.set(self.text_output.get())
        self.path_update = False
        self.scan_generation += 1
        generation = self.scan_generation
        self.root.after(450, lambda: self.scan_input(value, generation))
        self.refresh_buttons()

    def output_changed(self, key):
        if self.path_update:
            return
        self.automatic[key] = False
        if key == "text" and self.automatic["edits"]:
            self.path_update = True
            self.edits.set(self.text_output.get())
            self.path_update = False
        self.refresh_buttons()

    def scan_input(self, value, generation):
        if generation != self.scan_generation:
            return

        def scan():
            try:
                path = Path(value)
                count = sum(1 for item in path.rglob("*") if item.is_file() and item.suffix.lower() == ".sob") if path.is_dir() else int(path.is_file() and path.suffix.lower() == ".sob")
                self.events.put(("count", (generation, f"已找到 {count} 个 .sob 脚本文件")))
            except OSError as error:
                self.events.put(("count", (generation, "无法读取输入目录：" + str(error))))
        threading.Thread(target=scan, daemon=True).start()

    def drop(self, event):
        paths = self.root.tk.splitlist(event.data)
        if paths:
            self.source.set(paths[0])

    def browse_source(self, single=False):
        if single:
            result = filedialog.askopenfilename(title="选择 SOB 脚本（同目录需保留函数库及全局表）", filetypes=[("SOB 脚本", "*.sob"), ("全部文件", "*.*")])
        else:
            result = filedialog.askdirectory(title="选择 SCRIPT_CHS 文件夹")
        if result:
            self.source.set(result)

    def browse_output(self, variable):
        path = Path(variable.get()) if variable.get() else Path.cwd() / "SCRIPT_CHS_text"
        result = filedialog.asksaveasfilename(title="设置输出文件夹（输入新文件夹名称）", initialdir=str(path.parent),
                                            initialfile=path.name, confirmoverwrite=False)
        if result:
            variable.set(result)

    def browse_edits(self):
        result = filedialog.askdirectory(title="选择包含 manifest.json 和 texts / asm 的文本工程")
        if result:
            self.edits.set(result)

    def fresh_destination(self, variable):
        path = Path(variable.get()).resolve()
        if path.exists():
            index = 2
            candidate = path.with_name(path.name + f"_{index}")
            while candidate.exists():
                index += 1
                candidate = path.with_name(path.name + f"_{index}")
            if not messagebox.askokcancel("另存到新目录", f"已有目录：\n{path}\n\n本次保存到：\n{candidate}", parent=self.root):
                return None
            variable.set(str(candidate))
            path = candidate
        return path

    def progress(self, number, total, relative):
        now = time.monotonic()
        if now - self.progress_time >= 0.04 or number == total:
            self.events.put(("progress", (number, total, relative)))
            self.progress_time = now

    def worker(self, kind, function):
        self.busy = True
        self.cancel_event.clear()
        self.progress_time = 0
        self.progressbar["value"] = 0
        self.progress_label.set("0%")
        self.refresh_buttons()
        self.cancel_button.configure(state="normal")

        def execute():
            try:
                result = function()
                self.events.put((kind, result))
            except Exception as error:
                self.events.put(("error", (error, traceback.format_exc())))
        threading.Thread(target=execute, daemon=True).start()

    def start_export(self):
        try:
            source_codec = codecs.lookup(self.source_encoding.get().strip()).name
            target_codec = codecs.lookup(self.target_encoding.get().strip()).name
            destination = self.fresh_destination(self.text_output)
            if destination is None:
                return
            source = Path(self.source.get().strip().strip('"'))
            with_text, with_asm, with_ir = self.with_text.get(), self.with_asm.get(), self.with_ir.get()
            self.last_output = destination
            self.status.set("正在导出文本…")
            self.worker("exported", lambda: disassembler.run(source, destination, export_texts=with_text,
                        export_asm=with_asm, source_encoding=source_codec, target_encoding=target_codec,
                        progress=self.progress, cancel_event=self.cancel_event, export_ir=with_ir))
        except Exception as error:
            messagebox.showerror("无法开始", readable_error(error), parent=self.root)

    def start_preview(self):
        try:
            target_codec = codecs.lookup(self.target_encoding.get().strip()).name
            destination = self.fresh_destination(self.rebuilt)
            if destination is None:
                return
            source, edits = Path(self.source.get().strip().strip('"')), Path(self.edits.get())
            self.status.set("正在核对原文与译文，准备回封预览…")
            self.worker("preview", lambda: assembler.preview(source, edits, destination, self.progress,
                        self.cancel_event, target_encoding=target_codec))
        except Exception as error:
            messagebox.showerror("无法开始", readable_error(error), parent=self.root)

    def show_preview(self, plan):
        summary = plan.summary()
        dialog = tk.Toplevel(self.root)
        dialog.title("回封预览")
        dialog.geometry("760x470")
        dialog.transient(self.root)
        dialog.grab_set()
        area = ttk.Frame(dialog, padding=22)
        area.pack(fill="both", expand=True)
        ttk.Label(area, text=f'将回封 {summary["files"]} 个文件', font=("Microsoft YaHei UI", 16, "bold")).pack(anchor="w")
        strategy_names = {"in_place": "原位写入", "pointer_rewrite": "引用回填", "identity": "原样复制"}
        strategies = "、".join(strategy_names[value] for value in summary["strategies"])
        info = (f'改动  {summary["changed_entries"]:,} 条，其中 {summary["longer_entries"]:,} 条变长\n'
                f'文本字节变化  {summary["text_byte_delta"]:+,}，输出文件字节变化  {summary["file_byte_delta"]:+,}\n'
                f'方式  {strategies}\n冲突  {len(plan.conflicts)}    无法处理  {len(plan.blocked)}\n'
                f'编码  {plan.source_encoding} → {plan.target_encoding}\n输出到  {plan.destination}')
        ttk.Label(area, text=info, wraplength=710, justify="left").pack(anchor="w", pady=12)
        issues = tk.Text(area, height=6, wrap="word", bg="#ffffff", relief="flat", font=("Microsoft YaHei UI", 10))
        issues.pack(fill="both", expand=True)
        for conflict in plan.conflicts:
            issues.insert("end", f'{conflict["source"]} {conflict["object_id"]}\nTXT：{conflict["text"]}\nASM：{conflict["asm"]}\n\n')
        for blocked in plan.blocked:
            issues.insert("end", blocked["source"] + "：" + blocked["error"] + "\n\n")
        if not plan.conflicts and not plan.blocked:
            issues.insert("end", "校验完成。执行后写入独立目录；源脚本保留。")
        issues.configure(state="disabled")
        buttons = ttk.Frame(area)
        buttons.pack(fill="x", pady=(14, 0))

        def execute():
            dialog.destroy()
            self.last_output = plan.destination
            self.status.set("正在回封文本…")
            self.worker("rebuilt", lambda: assembler.run(plan, self.progress, self.cancel_event))
        ttk.Button(buttons, text="取消", command=dialog.destroy).pack(side="right")
        if not plan.conflicts and not plan.blocked:
            ttk.Button(buttons, text="执行", style="Primary.TButton", command=execute).pack(side="right", padx=(0, 10))
        else:
            self.status.set("回封已阻止，请先处理预览中的冲突或错误。")
        self.append_log(json.dumps(summary, ensure_ascii=False, indent=2))

    def poll(self):
        try:
            while True:
                kind, result = self.events.get_nowait()
                if kind == "count":
                    generation, value = result
                    if generation == self.scan_generation:
                        self.count.set(value)
                elif kind == "progress":
                    number, total, relative = result
                    percent = number / total * 100 if total else 0
                    self.progressbar["value"] = percent
                    self.progress_label.set(f"{percent:.0f}%")
                    self.status.set(f"正在处理 {relative}")
                else:
                    self.busy = False
                    self.cancel_button.configure(state="disabled")
                    self.refresh_buttons()
                    if kind == "error":
                        error, trace = result
                        self.status.set(readable_error(error))
                        self.append_log(trace)
                        self.save_failure_log(trace)
                    elif kind == "preview":
                        self.status.set("预览已就绪，请确认修改内容。")
                        self.show_preview(result)
                    elif kind == "exported":
                        summary = result["summary"]
                        self.status.set(f'已导出 {summary["text_entries"]:,} 条：人名、正文、选项及 {summary["ui_entries"] + summary["system_entries"]} 条界面/系统文本。')
                        self.append_log(f'输出：{self.last_output}\n脚本：{summary["files"]} 个；人名：{summary["name_entries"]:,} 条；正文：{summary["message_records"]:,} 条；选项：{summary["choice_entries"]:,} 条（{summary["choice_blocks"]} 组）。\n界面：{summary["ui_entries"]:,} 条；系统：{summary["system_entries"]:,} 条。\n人名与正文已逐条绑定；语音、缩进及结束符由回封器保留。\n覆盖：100% 字节已归属；原字节回放一致。\n外观推断：0；未分类数据：{summary["unresolved_data_bytes"]:,} 字节。\n完整报告：{self.last_output / "reports"}')
                        self.open_button.configure(state="normal")
                    elif kind == "rebuilt":
                        self.status.set(f'已回封 {result["files"]} 个文件，应用 {result["changed_entries"]:,} 条修改。')
                        self.append_log(json.dumps({key: value for key, value in result.items() if key != "files_report"}, ensure_ascii=False, indent=2))
                        self.open_button.configure(state="normal")
        except queue.Empty:
            pass
        self.root.after(80, self.poll)

    def refresh_buttons(self):
        can_export = bool(self.source.get().strip() and self.text_output.get().strip() and (self.with_text.get() or self.with_asm.get()))
        can_repack = bool(self.source.get().strip() and self.edits.get().strip() and self.rebuilt.get().strip())
        self.export_button.configure(state="normal" if can_export and not self.busy else "disabled")
        self.repack_button.configure(state="normal" if can_repack and not self.busy else "disabled")
        if not self.busy and not self.with_text.get() and not self.with_asm.get():
            self.status.set("请至少选择双行文本或 ASM 清单中的一种输出。")

    def append_log(self, text):
        self.log_lines.append(text)
        self.details.configure(state="normal")
        self.details.insert("end", text + "\n\n")
        self.details.see("end")
        self.details.configure(state="disabled")

    def save_failure_log(self, text):
        try:
            directory = Path(__file__).parent / "logs"
            directory.mkdir(exist_ok=True)
            (directory / "last_error.log").write_text(text, encoding="utf-8")
        except OSError:
            pass

    def toggle_details(self):
        if self.detail_open.get():
            self.details_frame.grid()
            self.root.geometry("1000x940")
        else:
            self.details_frame.grid_remove()
            self.root.geometry("1000x765")

    def open_output(self):
        if self.last_output and self.last_output.exists():
            os.startfile(str(self.last_output))

    def cancel(self):
        self.cancel_event.set()
        self.cancel_button.configure(state="disabled")
        self.status.set("正在取消，等待当前文件处理结束…")

    def close(self):
        if self.busy:
            self.cancel()
            self.root.after(100, self.close_when_idle)
        else:
            self.root.destroy()

    def close_when_idle(self):
        if self.busy:
            self.root.after(100, self.close_when_idle)
        else:
            self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--project", type=Path)
    args = parser.parse_args()
    default_input = Path(__file__).resolve().parents[2] / "SCRIPT_CHS"
    try:
        from tkinterdnd2 import TkinterDnD
        root = TkinterDnD.Tk()
        dragdrop = True
    except ImportError:
        root, dragdrop = tk.Tk(), False
    SobWindow(root, args.input or default_input, args.project, dragdrop)
    root.mainloop()


if __name__ == "__main__":
    main()
