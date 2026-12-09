// Bun audit waives advisories by ID, not by dependency path. Check the actual
// resolutions before permitting the documented, unpatched v3 consumers.
const { packages } = Bun.JSONC.parse(await Bun.file("bun.lock").text()) as {
  packages: Record<string, [string, ...unknown[]]>;
};
for (const [path, [resolution]] of Object.entries(packages)) {
  if (!resolution.startsWith("zod@")) continue;
  const version = resolution.slice(4);
  if (Bun.semver.satisfies(version, ">=4.6.6")) continue;
  if (path === "@coinbase/cdp-sdk/zod" && version === "3.25.76") continue;
  if (
    /(?:^|\/)(?:@reown\/appkit-wallet|@synthetixio\/synpress-(?:cache|metamask|phantom))\/zod$/.test(
      path,
    ) &&
    version === "3.22.4"
  )
    continue;
  throw new Error(`Unapproved Zod advisory exception: ${path} resolves ${resolution}`);
}

export {};
