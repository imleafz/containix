// JS 岛契约（Web UI 工程规范 §5）：仅通过 data-island 注册、按需加载与显式生命周期。
export interface IslandContext {
  name: string;
  nonce: string;
  signal: AbortSignal;
  props: unknown;
  /** 派发 `containix-*` DOM 事件；detail 仅放展示所需纯数据/纯文本。 */
  emit(eventName: string, detail?: unknown): void;
  /** 注册销毁回调（逆序执行，异常被隔离）。 */
  onCleanup(fn: () => void): void;
}

export interface IslandHandle {
  update?(props: unknown): void;
  destroy?(): void;
}

export interface IslandModule {
  mount(root: HTMLElement, ctx: IslandContext): IslandHandle | void | Promise<IslandHandle | void>;
}

export type IslandLoader = () => Promise<IslandModule>;
