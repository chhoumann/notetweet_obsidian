export function createBuildOptions({ production = false } = {}) {
  return {
    entryPoints: ["src/main.ts"],
    bundle: true,
    outfile: "main.js",
    format: "cjs",
    platform: "browser",
    target: "es2020",
    sourcemap: production ? false : "inline",
    treeShaking: true,
    external: ["obsidian"],
    logLevel: "info",
  };
}
