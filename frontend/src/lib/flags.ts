/**
 * Build-time feature flags. A flag is ON unless its variable is exactly "false".
 *
 * VITE_SETUP_TOKEN_FIELD: the first-administrator page asks for the setup token. The server requires the token
 * by default (BootstrapRequest.setup_token, CHANGELOG 1.1.1 item 6). Set it to "false" for a server that does not.
 */
export const flagOn = (value: string | undefined): boolean => value !== "false";

export const SETUP_TOKEN_FIELD = flagOn(import.meta.env.VITE_SETUP_TOKEN_FIELD);
