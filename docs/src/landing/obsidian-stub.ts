/**
 * The landing page runs the plugin's own parser from ../src. Those modules only
 * need Obsidian's TFile type and the TExternalFile class, so `obsidian` is
 * aliased to this file (see astro.config.mjs and tsconfig.json).
 */
export interface TFile {
	path: string;
	name: string;
	extension: string;
}

export class TExternalFile {}
