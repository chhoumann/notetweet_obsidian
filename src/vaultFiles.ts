import { TExternalFile, type TFile } from "obsidian";

// TExternalFile extends TFile starting in Obsidian 1.14.4.
export function isVaultFile(file: TFile | null): file is TFile {
	return !!file && !(typeof TExternalFile === "function" && file instanceof TExternalFile);
}
