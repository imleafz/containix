// 浏览器运行时入口：htmx 4 + hx-sse + 少量 CSP 安全小助手（Web UI 工程规范 §3.1/§5.1）。
// 禁止 CDN、内联脚本、eval/new Function、innerHTML 与 setAttribute("style", ...)。
import "htmx.org";
import "htmx.org/dist/ext/hx-sse";
import { startIslandRuntime, stopIslandRuntime } from "./islands/runtime";
// 供浏览器 E2E/调试动态 import 同一模块以构造隔离的运行时实例（不暴露额外全局）。
export { createIslandRuntime } from "./islands/runtime";

declare const htmx: {
  config: Record<string, unknown>;
  on(event: string, listener: (evt: Event) => void): void;
};

// htmx 4.0.2：implicitInheritance 保持默认 false；includeIndicatorCSS=false 由本地 CSS 控制。
htmx.config.includeIndicatorCSS = false;
htmx.config.morphIgnore = ["data-htmx-powered", "style"];
htmx.config.sse = {
  reconnectDelay: "3s",
  reconnectMaxDelay: "60s",
  reconnectJitter: 0.3,
  pauseOnBackground: true,
};

type ToastDetail = { level?: string; message?: string };

export function setupDialogs(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>("[data-dialog-open]").forEach((trigger) => {
    if (trigger.dataset.dialogReady === "true") return;
    trigger.dataset.dialogReady = "true";
    trigger.addEventListener("click", () => {
      const id = trigger.dataset.dialogOpen;
      if (!id) return;
      const dialog = document.getElementById(id);
      if (!(dialog instanceof HTMLDialogElement)) return;
      const restore = () => trigger.focus({ preventScroll: true });
      dialog.addEventListener("close", restore, { once: true });
      dialog.showModal();
    });
  });

  root.querySelectorAll<HTMLElement>("[data-dialog-close]").forEach((button) => {
    if (button.dataset.dialogCloseReady === "true") return;
    button.dataset.dialogCloseReady = "true";
    button.addEventListener("click", () => {
      button.closest("dialog")?.close();
    });
  });
}

// 一次性 API Key 明文展示面板：复制按钮与隐藏按钮，无内联脚本/样式，不缓存秘密。
export function setupTokenCopy(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>("[data-copy-token]").forEach((button) => {
    if (button.dataset.copyReady === "true") return;
    button.dataset.copyReady = "true";
    button.addEventListener("click", async () => {
      const panel = button.closest<HTMLElement>("[data-token-panel]");
      const token = panel?.querySelector<HTMLElement>("[data-token-value]")?.textContent || "";
      const status = panel?.querySelector<HTMLElement>("[data-copy-status]");
      if (!token) return;
      try {
        await navigator.clipboard.writeText(token);
        button.textContent = button.dataset.copiedLabel || "";
        if (status) status.textContent = button.dataset.copiedLabel || "";
      } catch {
        if (status) status.textContent = button.dataset.copyFailedLabel || "";
      }
    });
  });

  root.querySelectorAll<HTMLElement>("[data-dismiss-token]").forEach((button) => {
    if (button.dataset.dismissReady === "true") return;
    button.dataset.dismissReady = "true";
    button.addEventListener("click", () => {
      const panel = button.closest<HTMLElement>("[data-token-panel]");
      if (!panel) return;
      const section = panel.closest("section");
      const heading = section?.querySelector<HTMLElement>('h2[tabindex="-1"]');
      panel.remove();
      heading?.focus({ preventScroll: true });
    });
  });
}

export function setupPrefForms(root: ParentNode): void {
  root.querySelectorAll<HTMLFormElement>("[data-pref-form]").forEach((form) => {
    if (form.dataset.prefReady === "true") return;
    form.dataset.prefReady = "true";
    const select = form.querySelector("select");
    select?.addEventListener("change", () => form.requestSubmit());
  });
}

// htmx 4 交换 422 错误块后，将字段标为 aria-invalid 并关联 aria-describedby，聚焦错误汇总；
// 成功替换干净表单（错误汇总为空）时清除旧 ARIA 状态并把焦点移至新结果标题。
export function applyValidationFocus(root: ParentNode, afterSwap = false): void {
  root.querySelectorAll<HTMLElement>('[role="alert"][id$="-errors"]').forEach((summary) => {
    const formId = summary.id.slice(0, -"-errors".length);
    const form = document.getElementById(formId);
    const hasErrors = !!summary.textContent && !!summary.textContent.trim();
    if (!hasErrors) {
      // 整页 422 后字段错误节点由服务端渲染；htmx 成功清空汇总时同步移除字段错误节点与
      // 其 aria-describedby 引用（保留 help 等合法关联），避免残留可见错误/悬空 id。
      const removedErrorIDs = new Set<string>();
      form?.querySelectorAll<HTMLElement>('[id$="-error"]').forEach((node) => {
        if (node.id) removedErrorIDs.add(node.id);
        node.remove();
      });
      form?.querySelectorAll<HTMLElement>("[aria-invalid], [aria-describedby]").forEach((control) => {
        control.removeAttribute("aria-invalid");
        const described = (control.getAttribute("aria-describedby") || "")
          .split(/\s+/).filter((id) => id && id !== summary.id && !removedErrorIDs.has(id));
        if (described.length) control.setAttribute("aria-describedby", described.join(" "));
        else control.removeAttribute("aria-describedby");
      });
      return;
    }
    summary.querySelectorAll<HTMLElement>("[data-field]").forEach((item) => {
      const field = item.dataset.field;
      if (!field || !form) return;
      // 权限复选框组：fieldset 与所有同名控件均需 aria-invalid/aria-describedby。
      const fieldset = document.getElementById(formId + "-" + field);
      const controls = Array.from(form.querySelectorAll<HTMLElement>(
        `[name="${CSS.escape(field)}"], #${CSS.escape(formId + "-" + field)}`,
      ));
      const targets = fieldset ? [fieldset, ...controls.filter((c) => c !== fieldset)] : controls;
      // 422 片段仅交换错误汇总容器，关联到该容器（始终存在），避免悬空 id 引用。
      const errId = summary.id;
      for (const control of targets) {
        control.setAttribute("aria-invalid", "true");
        const described = (control.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
        if (!described.includes(errId)) described.push(errId);
        control.setAttribute("aria-describedby", described.join(" "));
      }
    });
    summary.focus({ preventScroll: true });
    summary.scrollIntoView({ block: "nearest" });
  });

  if (afterSwap) {
    const result = document.getElementById("demo-result");
    const summary = document.getElementById("demo-form-errors");
    if (result && (!summary || !summary.textContent?.trim()) && result.textContent?.trim()) {
      result.focus({ preventScroll: true });
    }
    // 设置页成功保存后表单被权威快照替换，把焦点移到状态提示，避免焦点落回 body。
    const settingsNotice = document.getElementById("settings-notice");
    if (settingsNotice && settingsNotice.textContent?.trim() && document.activeElement === document.body) {
      settingsNotice.focus({ preventScroll: true });
    }
  }
}

export function setupToastListener(): void {
  document.addEventListener("containix-toast", (event) => {
    const detail = (event as CustomEvent<ToastDetail>).detail;
    if (!detail || typeof detail.message !== "string") return;
    const region = detail.level === "danger"
      ? document.getElementById("toast-region-error")
      : document.getElementById("toast-region");
    if (!region) return;
    const node = document.createElement("div");
    node.className = "cx-toast";
    node.textContent = detail.message; // 纯文本，不拼 HTML
    region.append(node);
  });

  // hx-sse 对 `event: reset` 派发名为 "reset" 的 DOM 事件（detail {data, id}）；
  // 完整脏表单提示/401 跳转由 #82/#151 实现，骨架先整页重载以取得权威快照。
  document.addEventListener("reset", () => window.location.reload());
}

function init(root: ParentNode, afterSwap = false): void {
  setupDialogs(root);
  setupTokenCopy(root);
  setupPrefForms(root);
  applyValidationFocus(root, afterSwap);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => init(document));
} else {
  init(document);
}
setupToastListener();
// 标记本地小助手已装载，供 E2E 等待就绪（非业务状态，不写入 URL/日志）。
document.documentElement.dataset.uiReady = "true";
// htmx 4 的 htmx:after:swap 事件 detail 为 { ctx }；小助手幂等扫描整个文档。
htmx.on("htmx:after:swap", () => init(document, true));

// JS 岛运行时：静态映射按需加载 hashed chunk；不依赖 htmx 内部实现，可独立 stop/start。
let islands = startIslandRuntime();
Object.defineProperty(window, "ContainixIslands", {
  value: Object.freeze({
    scan(root: ParentNode = document): void {
      if (islands) islands.scan(root);
    },
    refresh(element: Element): void {
      if (islands) islands.refresh(element);
    },
    destroyAll(): void {
      if (islands) islands.destroyAll("api");
    },
    stop(): void {
      stopIslandRuntime();
      islands = null;
    },
    start(): void {
      if (!islands) islands = startIslandRuntime();
    },
    isRunning(): boolean {
      return islands ? islands.isRunning() : false;
    },
    activeCount(): number {
      return islands ? islands.activeCount() : 0;
    },
  }),
  writable: false,
  configurable: false,
});
