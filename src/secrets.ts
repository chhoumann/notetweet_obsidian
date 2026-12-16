import type { App } from "obsidian";

/**
 * Stable SecretStorage keys owned by this plugin. Obsidian requires secret ids
 * to be lowercase alphanumeric with optional dashes.
 */
export const LEGACY_TWITTER_SECRET_IDS = {
	apiKey: "notetweet-api-key",
	apiSecret: "notetweet-api-secret",
	accessToken: "notetweet-access-token",
	accessTokenSecret: "notetweet-access-token-secret",
} as const;

/** NoteTweet 0.7.0 kept every vault's scheduler password under this one id. */
export const LEGACY_SCHEDULER_PASSWORD_ID = "notetweet-scheduler-password";

/** This vault's scheduler password. Secret storage is shared by all vaults. */
export function schedulerPasswordSecretId(passwordKey: string): string {
	return `notetweet-scheduler-${passwordKey}-password`;
}

export type SecretIds = Partial<Record<keyof TwitterCredentials, string>>;

const SECRET_ID_MAX_LENGTH = 64;
const ACCOUNT_SECRET_PREFIX = "notetweet-account";

const ACCOUNT_SECRET_SUFFIX = {
	apiKey: "api-key",
	apiSecret: "api-secret",
	accessToken: "access-token",
	accessTokenSecret: "access-token-secret",
} as const satisfies Record<keyof TwitterCredentials, string>;

export const MAX_ACCOUNT_ID_LENGTH =
	SECRET_ID_MAX_LENGTH -
	ACCOUNT_SECRET_PREFIX.length -
	2 -
	Math.max(...Object.values(ACCOUNT_SECRET_SUFFIX).map(({ length }) => length));

export interface TwitterCredentials {
	apiKey: string;
	apiSecret: string;
	accessToken: string;
	accessTokenSecret: string;
}

/** True when this Obsidian build exposes the SecretStorage API (>= 1.11.4). */
export function hasSecretStorage(app: App): boolean {
	try {
		const storage = app.secretStorage;
		return (
			!!storage &&
			typeof storage.getSecret === "function" &&
			typeof storage.setSecret === "function"
		);
	} catch {
		return false;
	}
}

export function getSecret(app: App, id: string): string {
	try {
		return id ? (app.secretStorage?.getSecret(id) ?? "") : "";
	} catch {
		return "";
	}
}

export function setSecret(app: App, id: string, value: string): void {
	const storage = app.secretStorage;
	storage.setSecret(id, value);
	if (storage.getSecret(id) !== value) {
		throw new Error("Could not verify the saved secret.");
	}
}

const TWITTER_CREDENTIAL_FIELDS = Object.keys(
	ACCOUNT_SECRET_SUFFIX,
) as (keyof TwitterCredentials)[];

export function accountSecretId(
	accountId: string,
	field: keyof TwitterCredentials,
): string {
	return `${ACCOUNT_SECRET_PREFIX}-${accountId}-${ACCOUNT_SECRET_SUFFIX[field]}`;
}

export function getAccountCredentials(
	app: App,
	accountId: string,
	secretIds: SecretIds = {},
): TwitterCredentials {
	const read = (field: keyof TwitterCredentials) =>
		getSecret(app, secretIds[field] ?? accountSecretId(accountId, field));
	return {
		apiKey: read("apiKey"),
		apiSecret: read("apiSecret"),
		accessToken: read("accessToken"),
		accessTokenSecret: read("accessTokenSecret"),
	};
}

export function setAccountCredentials(
	app: App,
	accountId: string,
	credentials: TwitterCredentials,
): void {
	for (const field of TWITTER_CREDENTIAL_FIELDS) {
		setSecret(app, accountSecretId(accountId, field), credentials[field]);
	}
}

/** Only clear plugin-owned keys that no remaining account selected. */
export function clearAccountCredentials(app: App, accountId: string, retained: Set<string>): void {
	for (const field of TWITTER_CREDENTIAL_FIELDS) {
		const id = accountSecretId(accountId, field);
		if (!retained.has(id) && app.secretStorage.getSecret(id)) setSecret(app, id, "");
	}
}

/** All four Twitter credentials are present. Used by several connect paths. */
export function hasCompleteCredentials(credentials: TwitterCredentials): boolean {
	return Boolean(
		credentials.apiKey &&
			credentials.apiSecret &&
			credentials.accessToken &&
			credentials.accessTokenSecret,
	);
}
