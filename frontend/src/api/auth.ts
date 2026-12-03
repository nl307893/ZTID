import axios from "axios";

import { clearTokens, readTokens, writeTokens } from "../auth/storage";
import type {
  WebAuthnAuthenticationOptionsJSON,
  WebAuthnRegistrationOptionsJSON,
} from "../auth/webauthn";
import type {
  MfaMethod,
  ReauthInput,
  TokenPair,
  WebAuthnCredentialItem,
} from "../types";
import { api, API_ORIGIN } from "./client";

export interface RegisterInput {
  email: string;
  password: string;
  first_name: string;
  last_name: string;
}

export interface MfaChallenge {
  mfa_required: true;
  challenge_id: string;
  methods?: MfaMethod[];
}

export type LoginResult = TokenPair | MfaChallenge;

export async function login(email: string, password: string): Promise<LoginResult> {
  const response = await axios.post<LoginResult>(`${API_ORIGIN}/api/auth/login`, {
    email,
    password,
  });
  if (!("mfa_required" in response.data)) {
    writeTokens(response.data);
  }
  return response.data;
}

export async function verifyMfa(
  challenge_id: string,
  code: string,
): Promise<TokenPair> {
  const response = await axios.post<TokenPair>(
    `${API_ORIGIN}/api/auth/login/mfa`,
    { challenge_id, code },
  );
  writeTokens(response.data);
  return response.data;
}

export async function getWebAuthnLoginOptions(challenge_id: string): Promise<{
  webauthn_challenge_id: string;
  options: WebAuthnAuthenticationOptionsJSON;
}> {
  const response = await axios.post<{
    webauthn_challenge_id: string;
    options: WebAuthnAuthenticationOptionsJSON;
  }>(`${API_ORIGIN}/api/auth/login/mfa/webauthn/options`, { challenge_id });
  return response.data;
}

export async function verifyWebAuthnMfa(
  challenge_id: string,
  webauthn_challenge_id: string,
  credential: AuthenticationResponseJSON,
): Promise<TokenPair> {
  const response = await axios.post<TokenPair>(
    `${API_ORIGIN}/api/auth/login/mfa/webauthn`,
    { challenge_id, webauthn_challenge_id, credential },
  );
  writeTokens(response.data);
  return response.data;
}

export async function getPasskeyLoginOptions(): Promise<{
  webauthn_challenge_id: string;
  options: WebAuthnAuthenticationOptionsJSON;
}> {
  const response = await axios.post<{
    webauthn_challenge_id: string;
    options: WebAuthnAuthenticationOptionsJSON;
  }>(`${API_ORIGIN}/api/auth/login/webauthn/options`);
  return response.data;
}

export async function verifyPasskeyLogin(
  webauthn_challenge_id: string,
  credential: AuthenticationResponseJSON,
): Promise<TokenPair> {
  const response = await axios.post<TokenPair>(
    `${API_ORIGIN}/api/auth/login/webauthn`,
    { webauthn_challenge_id, credential },
  );
  writeTokens(response.data);
  return response.data;
}

export async function exchangeGoogleCode(code: string): Promise<TokenPair | MfaChallenge> {
  const response = await axios.post<TokenPair | MfaChallenge>(
    `${API_ORIGIN}/api/auth/google/exchange`,
    { code },
  );
  if (!("mfa_required" in response.data)) {
    writeTokens(response.data);
  }
  return response.data;
}

export async function setupTotp(reauth?: ReauthInput): Promise<{
  secret: string;
  provisioning_uri: string;
}> {
  const response = await api.post<{
    secret: string;
    provisioning_uri: string;
  }>("/auth/mfa/totp/setup", reauth ?? {});
  return response.data;
}

export async function confirmTotp(
  code: string,
): Promise<{ recovery_codes: string[] | null }> {
  const response = await api.post<{ recovery_codes: string[] | null }>(
    "/auth/mfa/totp/confirm",
    { code },
  );
  return response.data;
}

export async function disableTotp(reauth: ReauthInput): Promise<void> {
  await api.post("/auth/mfa/totp/disable", reauth);
}

export async function listWebAuthnCredentials(): Promise<{
  credentials: WebAuthnCredentialItem[];
  totp_enabled: boolean;
  icons: Record<string, string>;
}> {
  const response = await api.get<{
    credentials: WebAuthnCredentialItem[];
    totp_enabled: boolean;
    icons: Record<string, string>;
  }>("/auth/mfa/webauthn");
  return response.data;
}

export async function getWebAuthnRegisterOptions(reauth?: ReauthInput): Promise<{
  webauthn_challenge_id: string;
  options: WebAuthnRegistrationOptionsJSON;
}> {
  const response = await api.post<{
    webauthn_challenge_id: string;
    options: WebAuthnRegistrationOptionsJSON;
  }>("/auth/mfa/webauthn/options", reauth ?? {});
  return response.data;
}

export async function registerWebAuthnCredential(
  webauthn_challenge_id: string,
  credential: RegistrationResponseJSON,
  name?: string,
): Promise<{
  recovery_codes: string[] | null;
  credential: WebAuthnCredentialItem;
}> {
  const trimmedName = name?.trim();
  const response = await api.post<{
    recovery_codes: string[] | null;
    credential: WebAuthnCredentialItem;
  }>("/auth/mfa/webauthn", {
    webauthn_challenge_id,
    credential,
    ...(trimmedName ? { name: trimmedName } : {}),
  });
  return response.data;
}

export async function getPasskeyRegisterOptions(reauth: ReauthInput): Promise<{
  webauthn_challenge_id: string;
  options: WebAuthnRegistrationOptionsJSON;
}> {
  const response = await api.post<{
    webauthn_challenge_id: string;
    options: WebAuthnRegistrationOptionsJSON;
  }>("/auth/webauthn/login/create/options", reauth);
  return response.data;
}

export async function registerPasskeyCredential(
  webauthn_challenge_id: string,
  credential: RegistrationResponseJSON,
  name?: string,
): Promise<{
  credential: WebAuthnCredentialItem;
}> {
  const trimmedName = name?.trim();
  const response = await api.post<{
    recovery_codes: string[] | null;
    credential: WebAuthnCredentialItem;
  }>("/auth/webauthn/login/create", {
    webauthn_challenge_id,
    credential,
    ...(trimmedName ? { name: trimmedName } : {}),
  });
  return response.data;
}

export async function renameWebAuthnCredential(
  credentialId: string,
  name: string,
): Promise<{ credential: WebAuthnCredentialItem }> {
  const response = await api.patch<{ credential: WebAuthnCredentialItem }>(
    `/auth/mfa/webauthn/${encodeURIComponent(credentialId)}`,
    { name },
  );
  return response.data;
}

export async function deleteWebAuthnCredential(
  credentialId: string,
  reauth: ReauthInput,
): Promise<{ deleted: boolean; mfa_disabled: boolean }> {
  const response = await api.delete<{ deleted: boolean; mfa_disabled: boolean }>(
    `/auth/mfa/webauthn/${encodeURIComponent(credentialId)}`,
    { data: reauth },
  );
  return response.data;
}

export async function register(input: RegisterInput): Promise<TokenPair> {
  const response = await axios.post<TokenPair>(
    `${API_ORIGIN}/api/auth/register`,
    input,
  );
  writeTokens(response.data);
  return response.data;
}

export async function logout(): Promise<void> {
  const tokens = readTokens();
  clearTokens();
  if (!tokens) return;
  await axios
    .post(`${API_ORIGIN}/api/auth/logout`, { refresh_token: tokens.refresh_token })
    .catch(() => undefined);
}
