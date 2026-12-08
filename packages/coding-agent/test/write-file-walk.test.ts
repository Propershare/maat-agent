import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { verifyDirectoryChain } from "../src/maat/write-authorization.js";

/**
 * The dirfd chain walk proves no ancestor of a write DESTINATION is a symlink.
 *
 * Under the agent's AppArmor profile the ancestors above the workspace
 * (`/var/`, `/var/lib/`, `/var/lib/maat/`) are not openable — the profile grants
 * the workspace but not its parents — so the walk must fall back to lstat for
 * those components instead of failing the whole write.
 *
 * Contract note: `verifyDirectoryChain` takes the DESTINATION path. Its last
 * component is the filename and the one before it is the final directory, which
 * is never fallback-eligible (it must be held as an fd to be the base for the
 * temp file, the placement and the fsync).
 *
 * The lstat path is inherently one syscall weaker than an fd check: there is no
 * descriptor to re-validate and the path is re-resolved by name. That is
 * acceptable ONLY because those ancestors are root-owned.
 */

const roots: string[] = [];

const mkroot = (): string => {
	const dir = mkdtempSync(join(tmpdir(), "maat-walk-"));
	roots.push(dir);
	return dir;
};

afterAll(() => {
	for (const dir of roots) {
		try {
			chmodSync(dir, 0o755);
			rmSync(dir, { recursive: true, force: true });
		} catch {
			// best effort: a 0111 directory left behind must not fail the suite
		}
	}
});

let root = "";

beforeEach(() => {
	root = mkroot();
});

describe("verifyDirectoryChain", () => {
	it("reports every component as opened when the whole chain is readable", () => {
		const dir = join(root, "a", "b", "work");
		mkdirSync(dir, { recursive: true });
		const destination = join(dir, "artifact.txt");

		const chain = verifyDirectoryChain(destination);

		expect(chain.usedLstatFallback).toBe(false);
		expect(chain.components.length).toBeGreaterThan(0);
		for (const component of chain.components) {
			expect(component.mode).toBe("opened");
		}
		// The final directory is the component before the filename.
		expect(chain.components.at(-1)?.component.endsWith("work")).toBe(true);
	});

	it("falls back to lstat for a search-only ancestor the profile would refuse to open", () => {
		const ancestor = join(root, "xonly");
		const finalDir = join(ancestor, "inner");
		mkdirSync(finalDir, { recursive: true });
		const destination = join(finalDir, "artifact.txt");
		// 0111 allows traversal but not read: open(O_DIRECTORY) is refused, so
		// lstat is the only way to prove this component is not a symlink.
		chmodSync(ancestor, 0o111);

		const chain = verifyDirectoryChain(destination);

		const step = chain.components.find((c) => c.component.endsWith("xonly"));
		expect(step).toBeDefined();
		expect(step?.mode).toBe("lstat");
		expect(chain.usedLstatFallback).toBe(true);
		// The final directory must never be resolved by lstat.
		expect(chain.components.at(-1)?.component.endsWith("inner")).toBe(true);
		expect(chain.components.at(-1)?.mode).toBe("opened");
	});

	it("fails closed when an ancestor is a symlink", () => {
		const real = join(root, "real");
		mkdirSync(join(real, "inner"), { recursive: true });
		const link = join(root, "link");
		symlinkSync(real, link);

		expect(() => verifyDirectoryChain(join(link, "inner", "artifact.txt"))).toThrow(/ancestor|symbolic link/i);
	});

	it("fails closed when an ancestor is not a directory", () => {
		const file = join(root, "notadir");
		writeFileSync(file, "x");

		expect(() => verifyDirectoryChain(join(file, "inner", "artifact.txt"))).toThrow();
	});
});
