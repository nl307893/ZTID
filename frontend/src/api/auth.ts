import axios from "axios";

import { clearTokens, readTokens, writeTokens } from "../auth/storage";
import type { TokenPair } from "../types";
import { API_ORIGIN } from "./client";

export interface RegisterInput {
  email: string;
  password: string;
  first_name: string;
  last_name: string;
}

export interface MfaChallenge {
  mfa_required: true;
  challenge_id: string;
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

export async function setupTotp(): Promise<{
  secret: string;
  provisioning_uri: string;
}> {
  const response = await apiAuthPost<{
    secret: string;
    provisioning_uri: string;
  }>("/mfa/totp/setup", {});
  return response;
}

export async function confirmTotp(code: string): Promise<{ recovery_codes: string[] }> {
  return apiAuthPost<{ recovery_codes: string[] }>("/mfa/totp/confirm", { code });
}

export async function disableTotp(
  password?: string,
  code?: string,
): Promise<void> {
  await axios({
    method: "post",
    url: `${API_ORIGIN}/api/auth/mfa/totp/disable`,
    data: { password, code },
    headers: authorizationHeaders(),
  });
}

async function apiAuthPost<T>(path: string, data: object): Promise<T> {
  const tokens = readTokens();
  if (!tokens) throw new Error("Authentication required");
  const response = await axios.post<T>(`${API_ORIGIN}/api/auth${path}`, data, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  return response.data;
}

function authorizationHeaders(): Record<string, string> {
  const tokens = readTokens();
  return tokens ? { Authorization: `Bearer ${tokens.access_token}` } : {};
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
