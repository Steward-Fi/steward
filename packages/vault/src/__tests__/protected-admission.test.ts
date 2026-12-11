import { expect, test } from "bun:test";
import { ProtectedAdmissionError, ProtectedUnitAdmission } from "../protected-admission";

test("a timed-out second checkout never enters domain work, even when the pool recovers", async () => {
  const gate = new ProtectedUnitAdmission(1, 25);
  const checkout = Promise.withResolvers<void>();
  const drained = Promise.withResolvers<void>();
  let effects = 0;
  const first = gate.run(async (enter) => {
    await checkout.promise;
    try {
      enter();
      effects++;
    } finally {
      drained.resolve();
    }
  });
  await expect(first).rejects.toBeInstanceOf(ProtectedAdmissionError);
  await expect(
    gate.run(async (enter) => {
      enter();
      effects++;
    }),
  ).rejects.toBeInstanceOf(ProtectedAdmissionError);
  checkout.resolve();
  await drained.promise;
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(effects).toBe(0);
  await gate.run(async (enter) => {
    enter();
    await new Promise((resolve) => setTimeout(resolve, 40));
    effects++;
  });
  expect(effects).toBe(1);
});
