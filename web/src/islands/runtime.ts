// 通用 JS 岛运行时：data-island 挂载、按需动态 import、生命周期、事件隔离与卸载。
// 不依赖 htmx 内部对象（仅监听 htmx 4 的标准 DOM 生命周期事件），可独立 stop/start。
// CSP：无 eval/动态函数构造/内联脚本/内联样式；动态 import 仅使用静态映射。
import { loadIsland } from "./index";
import type { IslandContext, IslandHandle } from "./types";

const ISLAND_NAME = /^[a-z][a-z0-9-]{1,40}$/;
const EVENT_NAME = /^containix-[a-z0-9-]{1,60}$/;
const MAX_PROPS_LENGTH = 64 * 1024;

interface IslandRecord {
  name: string;
  controller: AbortController;
  handle: IslandHandle | null;
  cleanupFns: Array<() => void>;
  mounted: boolean;
  destroyed: boolean;
  props: unknown;
}

export interface IslandRuntime {
  start(): void;
  stop(): void;
  scan(root?: ParentNode): void;
  refresh(element: Element): void;
  destroyAll(reason?: string): void;
  isRunning(): boolean;
  activeCount(): number;
}

function readPageNonce(): string {
  const current = document.currentScript;
  if (current instanceof HTMLScriptElement && current.nonce) return current.nonce;
  const script = document.querySelector("script[src][nonce]");
  if (script instanceof HTMLScriptElement && script.nonce) return script.nonce;
  return "";
}

function parseProps(element: Element): { ok: boolean; value: unknown } {
  const raw = element.getAttribute("data-island-props");
  if (raw === null || raw.trim() === "") return { ok: true, value: {} };
  if (raw.length > MAX_PROPS_LENGTH) return { ok: false, value: null };
  try {
    const value = JSON.parse(raw) as unknown;
    if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, value: null };
    return { ok: true, value };
  } catch {
    return { ok: false, value: null };
  }
}

function dispatchIslandEvent(element: Element, name: string, detail: Record<string, unknown>): void {
  element.dispatchEvent(new CustomEvent(name, { detail, bubbles: true }));
}

function collectIslands(node: Node): HTMLElement[] {
  if (!(node instanceof Element)) return [];
  const roots: HTMLElement[] = [];
  if (node instanceof HTMLElement && node.matches("[data-island]")) roots.push(node);
  node.querySelectorAll<HTMLElement>("[data-island]").forEach((el) => roots.push(el));
  return roots;
}

export function createIslandRuntime(): IslandRuntime {
  const active = new Map<HTMLElement, IslandRecord>();
  let running = false;
  let observer: MutationObserver | null = null;
  let runtimeAbort: AbortController | null = null;
  let readyHandler: (() => void) | null = null;

  function emitLifecycle(element: HTMLElement, name: string, extra: Record<string, unknown> = {}): void {
    const detail = { island: element.dataset.island || "", id: element.id, ...extra };
    // 被移除（detached）的岛根无法把冒泡事件送到 document，故在 document 上派发，
    // 保证页面级监听器可以观察到卸载事件。
    if (element.isConnected) {
      dispatchIslandEvent(element, name, detail);
    } else {
      document.dispatchEvent(new CustomEvent(name, { detail }));
    }
  }

  function destroyIsland(element: HTMLElement, reason: string): void {
    const record = active.get(element);
    if (!record) return;
    active.delete(element);
    record.destroyed = true;
    try {
      record.handle?.destroy?.();
    } catch {
      // 单岛销毁失败不阻断其他岛与页面。
    }
    for (let i = record.cleanupFns.length - 1; i >= 0; i--) {
      try {
        record.cleanupFns[i]();
      } catch {
        // 同上，错误隔离且不回显细节。
      }
    }
    record.handle = null;
    record.cleanupFns = [];
    try {
      record.controller.abort();
    } catch {
      // AbortController.abort 同步派发 abort 事件，监听器异常在目标内已被隔离；
      // 若平台实现仍抛出则忽略以保证其他岛可继续销毁。
    }
    element.dataset.islandState = "destroyed";
    element.dataset.islandReady = "false";
    emitLifecycle(element, "containix-island-destroyed", { reason });
  }

  function destroyWithin(root: Element, reason: string): void {
    const records = [...active.keys()];
    for (const element of records) {
      if (element === root || root.contains(element)) destroyIsland(element, reason);
    }
  }

  function mountIsland(element: HTMLElement): void {
    if (!running || active.has(element) || !element.isConnected) return;
    if (element.dataset.islandReady === "true" && active.has(element)) return;
    const name = (element.dataset.island || "").trim();
    if (!ISLAND_NAME.test(name)) {
      element.dataset.islandState = "error";
      element.dataset.islandReady = "false";
      emitLifecycle(element, "containix-island-error", { reason: "invalid_name" });
      return;
    }
    const loader = loadIsland(name);
    if (!loader) {
      if (name === "terminal") {
        element.dataset.islandState = "deferred";
        element.dataset.islandReady = "false";
        emitLifecycle(element, "containix-island-unavailable", { reason: "strict_csp_admission_unmet" });
      } else {
        element.dataset.islandState = "error";
        element.dataset.islandReady = "false";
        emitLifecycle(element, "containix-island-unavailable", { reason: "unknown_island" });
      }
      return;
    }
    const parsed = parseProps(element);
    if (!parsed.ok) {
      element.dataset.islandState = "error";
      element.dataset.islandReady = "false";
      emitLifecycle(element, "containix-island-error", { reason: "invalid_props" });
      return;
    }
    const controller = new AbortController();
    const record: IslandRecord = {
      name,
      controller,
      handle: null,
      cleanupFns: [],
      mounted: false,
      destroyed: false,
      props: parsed.value,
    };
    active.set(element, record);
    element.dataset.islandState = "loading";
    element.dataset.islandReady = "false";
    const nonce = readPageNonce();
    const context: IslandContext = {
      name,
      nonce,
      signal: controller.signal,
      props: parsed.value,
      emit(eventName, detail) {
        if (!EVENT_NAME.test(eventName)) throw new Error("invalid island event name");
        element.dispatchEvent(new CustomEvent(eventName, { detail, bubbles: true }));
      },
      onCleanup(fn) {
        if (typeof fn === "function") record.cleanupFns.push(fn);
      },
    };
    void loader()
      .then(async (mod) => {
        if (record.destroyed || !element.isConnected) return;
        if (typeof mod.mount !== "function") throw new Error("missing mount export");
        const handle = await mod.mount(element, context);
        if (record.destroyed || !element.isConnected) {
          try {
            handle?.destroy?.();
          } catch {
            // 已卸载的迟到句柄按尽力释放处理，不向页面抛错。
          }
          return;
        }
        record.handle = handle ?? null;
        record.mounted = true;
        element.dataset.islandState = "mounted";
        element.dataset.islandReady = "true";
        emitLifecycle(element, "containix-island-mounted");
      })
      .catch(() => {
        if (record.destroyed) return;
        record.destroyed = true;
        active.delete(element);
        try {
          record.controller.abort();
        } catch {
          // ignore
        }
        element.dataset.islandState = "error";
        element.dataset.islandReady = "false";
        emitLifecycle(element, "containix-island-error", { reason: "mount_failed" });
      });
  }

  function refresh(element: Element): void {
    if (!running) return;
    if (!(element instanceof HTMLElement) || !element.matches("[data-island]")) return;
    const record = active.get(element);
    if (!record) {
      mountIsland(element);
      return;
    }
    if (!record.mounted || record.destroyed) return;
    const parsed = parseProps(element);
    if (!parsed.ok) {
      element.dataset.islandState = "error";
      element.dataset.islandReady = "false";
      emitLifecycle(element, "containix-island-error", { reason: "invalid_props" });
      destroyIsland(element, "invalid_props");
      return;
    }
    record.props = parsed.value;
    if (record.handle?.update) {
      try {
        record.handle.update(parsed.value);
        emitLifecycle(element, "containix-island-updated");
      } catch {
        destroyIsland(element, "update_failed");
        element.dataset.islandState = "error";
        element.dataset.islandReady = "false";
        emitLifecycle(element, "containix-island-error", { reason: "update_failed" });
      }
      return;
    }
    destroyIsland(element, "update");
    mountIsland(element);
  }

  function scan(root: ParentNode = document): void {
    if (!running) return;
    if (root instanceof HTMLElement && root.matches("[data-island]")) {
      if (active.has(root) && root.dataset.islandState === "mounted") refresh(root);
      else mountIsland(root);
    }
    root.querySelectorAll<HTMLElement>("[data-island]").forEach((element) => {
      if (active.get(element)?.mounted) return;
      mountIsland(element);
    });
  }

  const handleMutations = (records: MutationRecord[]): void => {
    if (!running) return;
    for (const record of records) {
      if (record.type === "attributes") {
        const target = record.target;
        if (!(target instanceof HTMLElement) || !target.matches("[data-island]")) continue;
        if (record.attributeName === "data-island-props") {
          refresh(target);
        } else if (record.attributeName === "data-island") {
          const existing = active.get(target);
          if (existing && existing.name !== (target.dataset.island || "")) destroyIsland(target, "name_changed");
          mountIsland(target);
        }
        continue;
      }
      for (const removed of record.removedNodes) {
        for (const element of collectIslands(removed)) {
          if (!element.isConnected) destroyIsland(element, "removed");
        }
      }
      for (const added of record.addedNodes) {
        for (const element of collectIslands(added)) {
          if (element.isConnected) scan(element);
        }
      }
    }
  };

  function start(): void {
    if (running) return;
    running = true;
    runtimeAbort = new AbortController();
    const signal = runtimeAbort.signal;
    observer = new MutationObserver(handleMutations);
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["data-island", "data-island-props"],
    });
    document.addEventListener(
      "htmx:after:process",
      (event) => {
        const target = event.target;
        if (target instanceof Element) scan(target);
        else scan(document);
      },
      { signal },
    );
    document.addEventListener(
      "htmx:before:cleanup",
      (event) => {
        if (event.target instanceof Element) destroyWithin(event.target, "htmx-cleanup");
      },
      { signal },
    );
    document.addEventListener(
      "htmx:after:swap",
      () => {
        for (const [element, record] of [...active.entries()]) {
          if (!element.isConnected) {
            destroyIsland(element, "removed");
            continue;
          }
          // htmx 4 的 innerHTML/outerHTML 过渡会按同名 id 复制旧属性并回写，
          // 可能覆盖岛在插入后立即写入的 data-island-state/ready；交换完成后恢复。
          if (record.mounted && !record.destroyed) {
            if (element.dataset.islandState !== "mounted") element.dataset.islandState = "mounted";
            if (element.dataset.islandReady !== "true") element.dataset.islandReady = "true";
          }
        }
      },
      { signal },
    );
    window.addEventListener("pagehide", () => destroyAll("pagehide"), { signal });
    const runInitialScan = () => scan(document);
    if (document.readyState === "loading") {
      readyHandler = runInitialScan;
      document.addEventListener("DOMContentLoaded", runInitialScan, { once: true, signal });
    } else {
      runInitialScan();
    }
  }

  function stop(): void {
    if (!running) return;
    running = false;
    destroyAll("runtime_stop");
    observer?.disconnect();
    observer = null;
    try {
      runtimeAbort?.abort();
    } catch {
      // ignore
    }
    runtimeAbort = null;
    if (readyHandler) {
      document.removeEventListener("DOMContentLoaded", readyHandler);
      readyHandler = null;
    }
  }

  function destroyAll(reason = "destroy_all"): void {
    for (const element of [...active.keys()]) destroyIsland(element, reason);
  }

  return {
    start,
    stop,
    scan,
    refresh,
    destroyAll,
    isRunning: () => running,
    activeCount: () => active.size,
  };
}

let currentRuntime: IslandRuntime | null = null;

// 入口调用：幂等启动并暴露最小运行时控制接口（不含业务数据/状态）。
export function startIslandRuntime(): IslandRuntime {
  if (!currentRuntime) {
    currentRuntime = createIslandRuntime();
    currentRuntime.start();
  }
  return currentRuntime;
}

export function stopIslandRuntime(): void {
  if (!currentRuntime) return;
  currentRuntime.stop();
  currentRuntime = null;
}
