// softfig depth guard for opencode (garden `meta/spec-depth.md` §8, §8a).
//
// Installed by `softfig agents scaffold` from the template embedded in the
// softfig binary. Do not edit: `softfig agents scaffold --check` hash-checks
// this file, and a mismatch refuses a loop launch. Rerun the scaffold instead.
//
// Scoped to sessions under the garden root; a no-op everywhere else. A plain
// default-export object (no `@opencode/plugin` import) loads on opencode 2.3
// and 2.4 alike (spec §13).

const GARDEN_ROOT = @@GARDEN_ROOT@@;
const SOFTFIG_BIN = @@SOFTFIG_BIN@@;

function inGarden(dir) {
  return typeof dir === "string" && (dir === GARDEN_ROOT || dir.startsWith(GARDEN_ROOT + "/"));
}

export default {
  id: "softfig-depth",
  async setup(ctx) {
    if (!inGarden(ctx?.location?.directory)) return;
    // Slice 4 (spec §10) adds the hooks here: depth injection
    // (`SOFTFIG_BIN depth hook --harness opencode --format text`), the write
    // guard, the token stop, secret redaction and the repeat-failure nudge.
    void SOFTFIG_BIN;
  },
};
