import axios from "axios";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { QRCodeSVG } from "qrcode.react";

import {
  confirmTotp,
  deleteWebAuthnCredential,
  disableTotp,
  getPasskeyRegisterOptions,
  getWebAuthnRegisterOptions,
  listWebAuthnCredentials,
  registerPasskeyCredential,
  registerWebAuthnCredential,
  renameWebAuthnCredential,
  setupTotp,
} from "../api/auth";
import { apiErrorMessage } from "../api/client";
import { deleteAccount, updateEmail, updateName, updatePassword } from "../api/users";
import { useAuth } from "../auth/AuthContext";
import {
  createWebAuthnCredential,
  webAuthnErrorMessage,
} from "../auth/webauthn";
import { type ReauthInput, type WebAuthnCredentialItem } from "../types";
import { WebAuthnCredList } from "../components/WebAuthnCredList";

function buildReauth(password: string, code: string): ReauthInput {
  return {
    ...(password ? { password } : {}),
    ...(code ? { code } : {}),
  };
}

export function ProfilePage() {
  const { profile, setProfile, logout } = useAuth();
  const navigate = useNavigate();

  const [firstName, setFirstName] = useState(profile?.first_name ?? "");
  const [lastName, setLastName] = useState(profile?.last_name ?? "");
  const [email, setEmail] = useState(profile?.email ?? "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [deletePassword, setDeletePassword] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  // MFA state
  const [mfaLoaded, setMfaLoaded] = useState(false);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [securityKeys, setSecurityKeys] = useState<WebAuthnCredentialItem[]>([]);
  const [passkeys, setPasskeys] = useState<WebAuthnCredentialItem[]>([]);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [fidoIcons, setFidoIcons] = useState<Record<string, string>>({});

  // TOTP setup / disable
  const [totpSetupPassword, setTotpSetupPassword] = useState("");
  const [totpSetupCode, setTotpSetupCode] = useState("");
  const [totpProvisioningUri, setTotpProvisioningUri] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  useEffect(() => {
    if (!profile) return;
    let active = true;
    listWebAuthnCredentials()
      .then((data) => {
        if (!active) return;
        setSecurityKeys(data.credentials.filter(c => c.type == "mfa"));
        setPasskeys(data.credentials.filter(c => c.type == "passkey"))
        setTotpEnabled(data.totp_enabled);
        setMfaLoaded(true);
        setFidoIcons(data.icons)
      })
      .catch((loadError) => {
        if (!active) return;
        setError(apiErrorMessage(loadError));
        setMfaLoaded(true);
      });
    return () => {
      active = false;
    };
  }, [profile?.id]);

  if (!profile) return <p className="page-message">Loading profile…</p>;

  const minimumPasswordLength = profile.mfa_enabled ? 8 : 15;

  async function saveName(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      setProfile(await updateName(firstName, lastName));
      setMessage("Name updated.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function saveEmail(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      setProfile(await updateEmail(email));
      setMessage("Email updated.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function savePassword(event: FormEvent) {
    event.preventDefault();
    if (Array.from(newPassword).length < minimumPasswordLength) {
      setError(
        `New password must be at least ${minimumPasswordLength} characters`,
      );
      return;
    }
    if (Array.from(newPassword).length > 128) {
      setError("New password must be at most 128 characters");
      return;
    }
    setError("");
    setMessage("");
    try {
      await updatePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setMessage("Password updated.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function removeAccount(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      await deleteAccount(deletePassword);
      await logout();
      navigate("/login");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function startTotp(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      const reauth = profile?.mfa_enabled
        ? buildReauth(totpSetupPassword, totpSetupCode)
        : undefined;
      const result = await setupTotp(reauth);
      setTotpProvisioningUri(result.provisioning_uri);
      setTotpSetupPassword("");
      setTotpSetupCode("");
      setMessage("Add this account to your authenticator app, then enter a code.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function confirmTotpSetup(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      const result = await confirmTotp(totpCode);
      if (result.recovery_codes) {
        setRecoveryCodes(result.recovery_codes);
      }
      setTotpProvisioningUri("");
      setTotpCode("");
      setTotpEnabled(true);
      if (profile) setProfile({ ...profile, mfa_enabled: true });
      setMessage("TOTP authenticator enabled.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function disableTotpMfa(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      await disableTotp(buildReauth(disablePassword, disableCode));
      setDisablePassword("");
      setDisableCode("");
      setTotpEnabled(false);
      const stillHasMfa = securityKeys.length > 0;
      if (!stillHasMfa) {
        setRecoveryCodes([]);
      }
      if (profile) setProfile({ ...profile, mfa_enabled: stillHasMfa });
      setMessage("TOTP authenticator disabled.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function handleAddSecurityKey(keySetupPassword: string, keySetupCode: string, newKeyName: string) {
    setError("");
    setMessage("");
    try {
      const reauth = profile?.mfa_enabled
        ? buildReauth(keySetupPassword, keySetupCode)
        : undefined;
      const { webauthn_challenge_id, options } =
        await getWebAuthnRegisterOptions(reauth);
      const credential = await createWebAuthnCredential(options);
      const result = await registerWebAuthnCredential(
        webauthn_challenge_id,
        credential,
        newKeyName,
      );
      setSecurityKeys((prev) => [...prev, result.credential]);
      if (result.recovery_codes) {
        setRecoveryCodes(result.recovery_codes);
      }
      if (profile) setProfile({ ...profile, mfa_enabled: true });
      setMessage(`Security key "${result.credential.name}" registered.`);
      return true;
    } catch (submitError) {
      setError(
        axios.isAxiosError(submitError)
          ? apiErrorMessage(submitError)
          : webAuthnErrorMessage(submitError),
      );
    }
    return false;
  }

  async function handleAddPasskey(keySetupPassword: string, keySetupCode: string, newKeyName: string) {
    setError("");
    setMessage("");
    try {
      const reauth = buildReauth(keySetupPassword, keySetupCode);
      const { webauthn_challenge_id, options } =
        await getPasskeyRegisterOptions(reauth);
      const credential = await createWebAuthnCredential(options);
      const result = await registerPasskeyCredential(
        webauthn_challenge_id,
        credential,
        newKeyName,
      );
      setPasskeys((prev) => [...prev, result.credential]);
      setMessage(`Passkey "${result.credential.name}" created.`);
      return true;
    } catch (submitError) {
      setError(
        axios.isAxiosError(submitError)
          ? apiErrorMessage(submitError)
          : webAuthnErrorMessage(submitError),
      );
    }
    return false;
  }

  async function handleRenameKey(credentialId: string, renameValue: string, keyKindCap: string) {
    setError("");
    setMessage("");
    try {
      const result = await renameWebAuthnCredential(credentialId, renameValue);
      setSecurityKeys((prev) =>
        prev.map((key) => (key.id === credentialId ? result.credential : key)),
      );
      setMessage(`${keyKindCap} renamed.`);
      return true;
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
    return false;
  }

  async function handleDeleteKey(credentialId: string, deleteKeyPassword: string, deleteKeyCode: string, keyKindCap: string) {
    setError("");
    setMessage("");
    try {
      const result = await deleteWebAuthnCredential(
        credentialId,
        buildReauth(deleteKeyPassword, deleteKeyCode),
      );
      setSecurityKeys((prev) => prev.filter((key) => key.id !== credentialId));
      if (result.mfa_disabled) {
        setRecoveryCodes([]);
      }
      if (profile) setProfile({ ...profile, mfa_enabled: !result.mfa_disabled });
      setMessage(`${keyKindCap} removed.`);
      return true;
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
    return false;
  }

  return (
    <main className="page stack">
      <h1>Profile</h1>
      <p className="muted">
        Signed in as {profile.role}. {profile.email}
      </p>
      {(message || error) && (
        <div
          className={`notice ${error ? "notice-error" : "notice-success"}`}
          role={error ? "alert" : "status"}
          aria-live={error ? "assertive" : "polite"}
        >
          <span>{error || message}</span>
          <button
            className="notice-dismiss"
            type="button"
            aria-label="Dismiss notification"
            onClick={() => {
              setMessage("");
              setError("");
            }}
          >
            ×
          </button>
        </div>
      )}

      <form className="card stack" onSubmit={saveName}>
        <h2>Name</h2>
        <label>
          First name
          <input value={firstName} onChange={(event) => setFirstName(event.target.value)} required maxLength={100} />
        </label>
        <label>
          Last name
          <input value={lastName} onChange={(event) => setLastName(event.target.value)} required maxLength={100} />
        </label>
        <button className="button" type="submit">Save name</button>
      </form>

      <form className="card stack" onSubmit={saveEmail}>
        <h2>Email</h2>
        <label>
          Email
          <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required maxLength={255} />
        </label>
        <button className="button" type="submit">Save email</button>
      </form>

      <form className="card stack" onSubmit={savePassword}>
        <h2>Password</h2>
        <label>
          Current password
          <input type="password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} required maxLength={128} autoComplete="current-password" />
        </label>
        <label>
          New password
          <input type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} required minLength={minimumPasswordLength} maxLength={128} autoComplete="new-password" />
        </label>
        <button className="button" type="submit">Change password</button>
      </form>

      <section className="card stack">
        <h2>Passkeys</h2>
        {!mfaLoaded ? <p className="muted">Loading details...</p> :
          <WebAuthnCredList
            type="passkey"
            securityKeys={passkeys}
            fidoIcons={fidoIcons}
            mfaEnabled={profile.mfa_enabled}
            totpEnabled={totpEnabled}
            onAddCredential={handleAddPasskey}
            onRenameCredential={handleRenameKey}
            onDeleteCredential={handleDeleteKey}
          ></WebAuthnCredList>}
      </section>

      <section className="card stack">
        <h2>Two-factor authentication</h2>
        <p className="muted">
          {profile.mfa_enabled
            ? "MFA is enabled on your account."
            : "MFA is optional and currently disabled."}
        </p>

        {!mfaLoaded ? (
          <p className="muted">Loading MFA settings…</p>
        ) : (
          <>
            <div className="stack">
              <h3>Authenticator app (TOTP)</h3>
              <p>
                {totpEnabled
                  ? "TOTP authenticator app is enabled."
                  : "TOTP authenticator app is not set up."}
              </p>

              {!totpEnabled && (
                <>
                  {!totpProvisioningUri && (
                    <form className="stack" onSubmit={startTotp}>
                      {profile.mfa_enabled && (
                        <>
                          <p className="muted">
                            Confirm your identity before adding another MFA method.
                          </p>
                          <label>
                            Password
                            <input
                              type="password"
                              value={totpSetupPassword}
                              onChange={(event) => setTotpSetupPassword(event.target.value)}
                              maxLength={128}
                              autoComplete="current-password"
                            />
                          </label>
                          <label>
                            Or recovery code
                            <input
                              value={totpSetupCode}
                              onChange={(event) => setTotpSetupCode(event.target.value)}
                              maxLength={64}
                              autoComplete="one-time-code"
                            />
                          </label>
                        </>
                      )}
                      <button className="button" type="submit">
                        Set up authenticator app
                      </button>
                    </form>
                  )}
                  {totpProvisioningUri && (
                    <form className="stack" onSubmit={confirmTotpSetup}>
                      <p>
                        Scan this QR code using Google Authenticator,
                        Microsoft Authenticator or another TOTP application.
                      </p>

                      <div className="totp-qr">
                        <QRCodeSVG
                          value={totpProvisioningUri}
                          size={220}
                          level="M"
                        />
                      </div>

                      <label>
                        6-digit verification code
                        <input
                          value={totpCode}
                          onChange={(event) =>
                            setTotpCode(event.target.value.replace(/\D/g, "").slice(0, 6))
                          }
                          required
                          minLength={6}
                          maxLength={6}
                          inputMode="numeric"
                          autoComplete="one-time-code"
                        />
                      </label>

                      <button
                        className="button"
                        type="submit"
                        disabled={totpCode.length !== 6}
                      >
                        Confirm and enable TOTP
                      </button>
                    </form>
                  )}
                </>
              )}

              {totpEnabled && (
                <form className="stack" onSubmit={disableTotpMfa}>
                  <label>
                    Password
                    <input
                      type="password"
                      value={disablePassword}
                      onChange={(event) => setDisablePassword(event.target.value)}
                      maxLength={128}
                      autoComplete="current-password"
                    />
                  </label>
                  <label>
                    Or current TOTP / recovery code
                    <input
                      value={disableCode}
                      onChange={(event) => setDisableCode(event.target.value)}
                      maxLength={64}
                      autoComplete="one-time-code"
                    />
                  </label>
                  <button className="button" type="submit">
                    Disable TOTP
                  </button>
                </form>
              )}
            </div>

            <hr />

            <WebAuthnCredList
              type="mfa"
              securityKeys={securityKeys}
              fidoIcons={fidoIcons}
              mfaEnabled={profile.mfa_enabled}
              totpEnabled={totpEnabled}
              onAddCredential={handleAddSecurityKey}
              onRenameCredential={handleRenameKey}
              onDeleteCredential={handleDeleteKey}
            ></WebAuthnCredList>
          </>
        )}

        {recoveryCodes.length > 0 && (
          <div>
            <h3>Recovery codes</h3>
            <p className="muted">Save these once. They will not be shown again.</p>
            <ul>{recoveryCodes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
          </div>
        )}
      </section>

      <form className="card stack danger-card" onSubmit={removeAccount}>
        <h2>Delete account</h2>
        <label>
          Confirm with your password
          <input type="password" value={deletePassword} onChange={(event) => setDeletePassword(event.target.value)} required maxLength={128} autoComplete="current-password" />
        </label>
        <button className="button danger" type="submit">Delete account</button>
      </form>
    </main>
  );
}
