# Obsidian review rules for Oxlint

Load `index.mjs` through `jsPlugins` and enable the desired `obsidianmd/*` rules.
The module uses Node 24 and Oxlint's `createOnce` visitors. Run from the
plugin root so the command rule can read `manifest.json`.

These seven checks preserve the diagnostics enabled in NoteTweet with
[obsidianmd/eslint-plugin 0.6.0](https://github.com/obsidianmd/eslint-plugin/tree/0.6.0)
and Oxlint 1.97.0. See [LICENSE](LICENSE) for the upstream license.

| Rule                                      | Scope                                                                                                                          |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `no-static-styles-assignment`             | Fixed inline styles, including CSS helper calls. Clearing values and setting custom properties through helpers remain allowed. |
| `prefer-window-timers`                    | Bare timers and animation frames, plus timers on `activeWindow`.                                                               |
| `prefer-active-doc`                       | The global document, accounting for main-window UI, listeners and code handling multiple documents.                            |
| `no-global-this`                          | Runtime references to unshadowed `global` or `globalThis`.                                                                     |
| `detach-leaves`                           | Direct detach calls in a plugin's `onunload`, including local subclasses.                                                      |
| `settings-tab/no-manual-html-headings`    | Manual headings on a settings tab's own container or a `containerEl` parameter.                                                |
| `commands/no-plugin-name-in-command-name` | Literal command names that repeat the manifest name. The `pluginName` rule option overrides the manifest.                      |

The comparison target is `pnpm run lint`. Oxlint provides syntax and scope
information to these visitors. The previous integration had no TypeScript
program either, so it could not follow imported base classes or disambiguate
non-DOM `style` fields by type. No CSS or manifest validation rules were enabled.
These rules report diagnostics only. They do not implement editor suggestions
or automatic rewrites.

Run `pnpm run test tests/lint.test.ts` to exercise the configured rules through
the Oxlint CLI, including valid examples, invalid examples and scope exclusions.
