// 浏览器运行时入口：htmx 4 + hx-sse + 少量 CSP 安全小助手（Web UI 工程规范 §3.1/§5.1）。
// 禁止 CDN、内联脚本、eval/new Function、innerHTML 与 setAttribute("style", ...)。
import "htmx.org";
import "htmx.org/dist/ext/hx-sse";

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

export function setupPrefForms(root: ParentNode): void {
  root.querySelectorAll<HTMLFormElement>("[data-pref-form]").forEach((form) => {
    if (form.dataset.prefReady === "true") return;
    form.dataset.prefReady = "true";
    const select = form.querySelector("select");
    select?.addEventListener("change", () => form.requestSubmit());
  });
}

// htmx 4 交换 422 错误块后，将字段标为 aria-invalid 并关联 aria-describedby，聚焦错误汇总。
export function applyValidationFocus(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>('[role="alert"][id$="-errors"]').forEach((summary) => {
    if (!summary.textContent || !summary.textContent.trim()) return;
    const formId = summary.id.slice(0, -"-errors".length);
    const form = document.getElementById(formId);
    summary.querySelectorAll<HTMLElement>("[data-field]").forEach((item) => {
      const field = item.dataset.field;
      if (!field || !form) return;
      const control = form.querySelector<HTMLElement>(
        `[name="${CSS.escape(field)}"], #${CSS.escape(formId + "-" + field)}`,
      );
      if (!control) return;
      control.setAttribute("aria-invalid", "true");
      const described = (control.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
      // 422 片段仅交换错误汇总容器，关联到该容器（始终存在），避免悬空 id 引用。
      const errId = summary.id;
      if (!described.includes(errId)) described.push(errId);
      control.setAttribute("aria-describedby", described.join(" "));
    });
    summary.focus({ preventScroll: true });
    summary.scrollIntoView({ block: "nearest" });
  });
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

  // SSE reset/401 骨架：完整连接与脏表单提示由 #82/#151 实现。
  document.addEventListener("containix-reset", () => window.location.reload());
}

function init(root: ParentNode): void {
  setupDialogs(root);
  setupPrefForms(root);
  applyValidationFocus(root);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => init(document));
} else {
  init(document);
}
setupToastListener();
// htmx 4 的 htmx:after:swap 事件 detail 为 { ctx }；小助手幂等扫描整个文档。
htmx.on("htmx:after:swap", () => init(document));
