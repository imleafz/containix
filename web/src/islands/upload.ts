// 上传增强骨架岛：仅处理拖拽/文件选择与事件转发（不发网络请求），
// 原生 file input + 表单提交仍是可用的键盘/无 JS 路径；实际上传/进度由后续 #148 承接。
import type { IslandContext, IslandHandle } from "./types";

function summarize(files: FileList | null): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  if (!files) return out;
  for (let i = 0; i < files.length && i < 32; i++) {
    const file = files.item(i);
    if (!file) continue;
    out.push({ name: file.name.slice(0, 255), size: file.size, type: file.type.slice(0, 120) });
  }
  return out;
}

export function mount(root: HTMLElement, ctx: IslandContext): IslandHandle {
  const input = root.querySelector<HTMLInputElement>('input[type="file"]');
  const handleDragOver = (event: DragEvent) => {
    event.preventDefault();
    root.classList.add("cx-upload-dragover");
  };
  const handleDragLeave = () => root.classList.remove("cx-upload-dragover");
  const handleDrop = (event: DragEvent) => {
    event.preventDefault();
    root.classList.remove("cx-upload-dragover");
    const files = summarize(event.dataTransfer?.files ?? null);
    if (files.length > 0) ctx.emit("containix-upload-files", { files, source: "drop" });
  };
  const handleChange = () => {
    const files = summarize(input?.files ?? null);
    if (files.length > 0) ctx.emit("containix-upload-files", { files, source: "input" });
  };
  root.addEventListener("dragover", handleDragOver, { signal: ctx.signal });
  root.addEventListener("dragleave", handleDragLeave, { signal: ctx.signal });
  root.addEventListener("drop", handleDrop, { signal: ctx.signal });
  input?.addEventListener("change", handleChange, { signal: ctx.signal });
  root.dataset.uploadReady = "true";

  return {
    destroy() {
      root.classList.remove("cx-upload-dragover");
      delete root.dataset.uploadReady;
    },
  };
}
