import { FormEvent, useState } from "react";
import type { WebAuthnCredentialItem, WebAuthnCredType } from "../types";
import { DateTime } from "./DateTime";
import { isWebAuthnSupported } from "../auth/webauthn";

export interface WebAuthnCredListProps {
  type: WebAuthnCredType;
  securityKeys: WebAuthnCredentialItem[];
  fidoIcons: Record<string, string>;
  mfaEnabled: boolean;
  totpEnabled: boolean;
  onAddCredential: (keySetupPassword: string, keySetupCode: string, newKeyName: string) => Promise<boolean>;
  onRenameCredential: (credentialId: string, renameValue: string, keyKindCap: string) => Promise<boolean>;
  onDeleteCredential: (credentialId: string, deleteKeyPassword: string, deleteKeyCode: string, keyKindCap: string) => Promise<boolean>;
}

export function WebAuthnCredList({ type, securityKeys, fidoIcons, mfaEnabled, totpEnabled, onAddCredential, onRenameCredential, onDeleteCredential }: WebAuthnCredListProps) {
  const keyKind = type == "mfa" ? "security key" : "passkey";
  const keyKindCap = type == "mfa" ? "Security key" : "Passkey";

  // Registration
  const [newKeyName, setNewKeyName] = useState("");
  const [keySetupPassword, setKeySetupPassword] = useState("");
  const [keySetupCode, setKeySetupCode] = useState("");
  const [keyPending, setKeyPending] = useState(false);

  // Rename / delete
  const [renamingKeyId, setRenamingKeyId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [deletingKeyId, setDeletingKeyId] = useState<string | null>(null);
  const [deleteKeyPassword, setDeleteKeyPassword] = useState("");
  const [deleteKeyCode, setDeleteKeyCode] = useState("");

  const webAuthnSupported = isWebAuthnSupported();

  async function handleAddSecurityKey(event: FormEvent) {
    event.preventDefault();
    setKeyPending(true);
    if (await onAddCredential(keySetupPassword, keySetupCode, newKeyName)) {
      setNewKeyName("");
      setKeySetupPassword("");
      setKeySetupCode("");
    }
    setKeyPending(false);
  }

  async function handleRenameKey(event: FormEvent, credentialId: string) {
    event.preventDefault();
    if (await onRenameCredential(credentialId, renameValue, keyKindCap)) {
      setRenamingKeyId(null);
      setRenameValue("");
    }
  }

  async function handleDeleteKey(event: FormEvent, credentialId: string) {
    event.preventDefault();
    if (await onDeleteCredential(credentialId, deleteKeyPassword, deleteKeyCode, keyKindCap)) {
      setDeletingKeyId(null);
      setDeleteKeyPassword("");
      setDeleteKeyCode("");
    }
  }

  return (<div className="stack">
    <h3>{keyKindCap}</h3>
    {securityKeys.length === 0 ? (
      <p className="muted">No {keyKind}s.</p>
    ) : (
      <ul className="key-list">
        {securityKeys.map((key) => (
          <li key={key.id} className="key-item">
            <div className="key-item-head">
              <div>
                {fidoIcons[key.aaguid] && (new URL(fidoIcons[key.aaguid]).protocol == "data:")
                  ? <img src={fidoIcons[key.aaguid]} alt="Authenticator icon" className="key-icon"></img>
                  : ""}
                <strong>{key.name}</strong>
                <p className="muted">
                  {key.last_used
                    ? (<>Last used <DateTime date={key.last_used}></DateTime></>)
                    : "Never used"}
                  {key.backed_up ? " · Backed up" : ""}
                  <br />
                  Added <DateTime date={key.registered_at}></DateTime>
                </p>
              </div>
              <div className="key-actions">
                <button
                  className="button secondary button-sm"
                  type="button"
                  onClick={() => {
                    setRenamingKeyId(key.id);
                    setRenameValue(key.name);
                    setDeletingKeyId(null);
                  }}
                >
                  Rename
                </button>
                <button
                  className="button danger button-sm"
                  type="button"
                  onClick={() => {
                    setDeletingKeyId(key.id);
                    setDeleteKeyPassword("");
                    setDeleteKeyCode("");
                    setRenamingKeyId(null);
                  }}
                >
                  Remove
                </button>
              </div>
            </div>

            {renamingKeyId === key.id && (
              <form
                className="stack"
                onSubmit={(event) => handleRenameKey(event, key.id)}
              >
                <label>
                  New {keyKind} name
                  <input
                    value={renameValue}
                    onChange={(event) => setRenameValue(event.target.value)}
                    required
                    maxLength={64}
                  />
                </label>
                <div className="key-actions">
                  <button className="button button-sm" type="submit">
                    Save name
                  </button>
                  <button
                    className="button secondary button-sm"
                    type="button"
                    onClick={() => setRenamingKeyId(null)}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {deletingKeyId === key.id && (
              <form
                className="stack"
                onSubmit={(event) => handleDeleteKey(event, key.id)}
              >
                <p className="muted">
                  Confirm with your password or an MFA code to remove this {keyKind}.
                </p>
                <label>
                  Password
                  <input
                    type="password"
                    value={deleteKeyPassword}
                    onChange={(event) => setDeleteKeyPassword(event.target.value)}
                    maxLength={128}
                    autoComplete="current-password"
                  />
                </label>
                <label>
                  Or {totpEnabled && "TOTP /"} recovery code
                  <input
                    value={deleteKeyCode}
                    onChange={(event) => setDeleteKeyCode(event.target.value)}
                    maxLength={64}
                    autoComplete="one-time-code"
                  />
                </label>
                <div className="key-actions">
                  <button className="button danger button-sm" type="submit">
                    Confirm removal
                  </button>
                  <button
                    className="button secondary button-sm"
                    type="button"
                    onClick={() => setDeletingKeyId(null)}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </li>
        ))}
      </ul>
    )}

    <form className="stack" onSubmit={handleAddSecurityKey}>
      <label>
        {keyKindCap} name (optional)
        <input
          value={newKeyName}
          onChange={(event) => setNewKeyName(event.target.value)}
          maxLength={64}
          placeholder="e.g. YubiKey 5"
        />
      </label>
      {(type == "passkey" || mfaEnabled) && (
        <>
          <p className="muted">
            Confirm your identity before {type == "mfa" ? "registering an additional security key" : "creating a passkey"}.
          </p>
          <label>
            Password
            <input
              type="password"
              value={keySetupPassword}
              onChange={(event) => setKeySetupPassword(event.target.value)}
              maxLength={128}
              autoComplete="current-password"
            />
          </label>
          <label>
            Or {totpEnabled && "TOTP /"} recovery code
            <input
              value={keySetupCode}
              onChange={(event) => setKeySetupCode(event.target.value)}
              maxLength={64}
              autoComplete="one-time-code"
            />
          </label>
        </>
      )}
      <button
        className="button"
        type="submit"
        disabled={keyPending || !webAuthnSupported}
      >
        {keyPending ? `Waiting for ${keyKind}…` : (type == "mfa" ? "Add security key" : "Create passkey")}
      </button>
      {!webAuthnSupported && (
        <p className="muted">
          {keyKindCap} are not supported in this browser.
        </p>
      )}
    </form>
  </div>)
}