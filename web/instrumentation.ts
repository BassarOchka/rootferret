export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  await (await import("./lib/setup")).announceSetup();
  (await import("./lib/scheduler")).startScheduler();
}
