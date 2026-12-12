/** Bound the second-slot wait while request-owned transactions hold the first.
 * A timed-out driver checkout may settle later: retain its admission slot
 * until it drains, and refuse at entry before running any domain operation. */
export class ProtectedAdmissionError extends Error {
  constructor() {
    super("Protected execution capacity unavailable");
  }
}
export class ProtectedUnitAdmission {
  private active = 0;
  constructor(
    private readonly limit: number,
    private readonly waitMs: number,
  ) {}
  async run<T>(acquire: (enter: () => void) => Promise<T>): Promise<T> {
    if (this.active >= this.limit) throw new ProtectedAdmissionError();
    this.active++;
    const deadline = performance.now() + this.waitMs;
    let closed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        closed = true;
        reject(new ProtectedAdmissionError());
      }, this.waitMs);
    });
    const enter = () => {
      if (closed || performance.now() >= deadline) throw new ProtectedAdmissionError();
      clearTimeout(timer);
      closed = true;
    };
    const unit = Promise.resolve()
      .then(() => acquire(enter))
      .finally(() => {
        clearTimeout(timer);
        this.active--;
      });
    return Promise.race([unit, timeout]);
  }
}
