// CodeMirror 最小编辑器岛：必须通过 EditorView.cspNonce 传递每响应 nonce，
// 使 style-mod 注入的 <style> 带 nonce；销毁时 view.destroy()、恢复原生 textarea，
// 并在最后一个编辑器销毁后移除 style-mod 注入的 <style>（避免遗留样式节点）。
import { basicSetup, EditorView } from "codemirror";
import type { IslandContext, IslandHandle } from "./types";

let activeEditors = 0;
let snapshotStyles = new Set<HTMLStyleElement>();
const createdStyles = new Set<HTMLStyleElement>();

function findSource(root: HTMLElement): HTMLTextAreaElement {
  const source = root.querySelector("textarea[data-editor-source]");
  if (!(source instanceof HTMLTextAreaElement)) throw new Error("missing editor source");
  return source;
}

function collectCreatedStyles(): void {
  for (const style of document.querySelectorAll<HTMLStyleElement>("style")) {
    if (snapshotStyles.has(style)) continue;
    if (style.textContent && style.textContent.includes(".cm-")) createdStyles.add(style);
  }
}

export function mount(root: HTMLElement, ctx: IslandContext): IslandHandle {
  if (!ctx.nonce) throw new Error("missing CSP nonce");
  const source = findSource(root);
  const host = document.createElement("div");
  host.className = "cx-editor-host";
  if (activeEditors === 0) {
    snapshotStyles = new Set(document.querySelectorAll<HTMLStyleElement>("style"));
  }
  activeEditors += 1;
  let view: EditorView | null = null;
  try {
    view = new EditorView({
      doc: source.value,
      parent: host,
      extensions: [
        basicSetup,
        EditorView.cspNonce.of(ctx.nonce),
        EditorView.updateListener.of((update) => {
          if (!update.docChanged) return;
          source.value = update.state.doc.toString();
          ctx.emit("containix-editor-change", { value: source.value });
        }),
      ],
    });
    collectCreatedStyles();
  } catch (err) {
    activeEditors -= 1;
    host.remove();
    throw err;
  }
  source.hidden = true;
  root.appendChild(host);
  root.dataset.editorReady = "true";

  return {
    destroy() {
      view?.destroy();
      view = null;
      host.remove();
      source.hidden = false;
      delete root.dataset.editorReady;
      activeEditors = Math.max(0, activeEditors - 1);
      if (activeEditors === 0) {
        for (const style of createdStyles) style.remove();
        createdStyles.clear();
      }
    },
  };
}
