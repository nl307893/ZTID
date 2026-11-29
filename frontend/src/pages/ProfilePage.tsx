import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { QRCodeSVG } from "qrcode.react";
import { apiErrorMessage } from "../api/client";
import { deleteAccount, updateEmail, updateName, updatePassword } from "../api/users";
import { useAuth } from "../auth/AuthContext";
import { confirmTotp, disableTotp, setupTotp } from "../api/auth";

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
  const [totpProvisioningUri, setTotpProvisioningUri] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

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

  async function startTotp() {
    setError("");
    setMessage("");
    try {
      const result = await setupTotp();
      setTotpProvisioningUri(result.provisioning_uri);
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
      setRecoveryCodes(result.recovery_codes);
      setTotpProvisioningUri("");
      setTotpCode("");
      if (profile) setProfile({ ...profile, mfa_enabled: true });
      setMessage("TOTP MFA enabled.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
  }

  async function disableTotpMfa(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      await disableTotp(disablePassword || undefined, disableCode || undefined);
      setDisablePassword("");
      setDisableCode("");
      if (profile) setProfile({ ...profile, mfa_enabled: false });
      setMessage("TOTP MFA disabled.");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    }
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
          <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
        </label>
        <button className="button" type="submit">Save email</button>
      </form>

      <form className="card stack" onSubmit={savePassword}>
        <h2>Password</h2>
        <label>
          Current password
          <input type="password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} required autoComplete="current-password" />
        </label>
        <label>
          New password
          <input type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} required minLength={minimumPasswordLength} autoComplete="new-password" />
        </label>
        <button className="button" type="submit">Change password</button>
      </form>

      <section className="card stack">
        <h2>Two-factor authentication</h2>
        <p>{profile.mfa_enabled ? "TOTP MFA is enabled." : "TOTP MFA is optional and currently disabled."}</p>
        {!profile.mfa_enabled && (
          <>
            <button className="button" type="button" onClick={startTotp}>
              Set up authenticator app
            </button>
            {totpProvisioningUri && (
              <form className="stack" onSubmit={confirmTotpSetup}>
                <div className="stack">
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
                    Confirm and enable MFA
                  </button>
                </div>
              </form>
            )}
          </>
        )}
        {profile.mfa_enabled && (
          <form className="stack" onSubmit={disableTotpMfa}>
            <label>
              Password
              <input
                type="password"
                value={disablePassword}
                onChange={(event) => setDisablePassword(event.target.value)}
                autoComplete="current-password"
              />
            </label>
            <label>
              Or current TOTP code
              <input
                value={disableCode}
                onChange={(event) => setDisableCode(event.target.value)}
                autoComplete="one-time-code"
              />
            </label>
            <button className="button" type="submit">Disable MFA</button>
          </form>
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
          <input type="password" value={deletePassword} onChange={(event) => setDeletePassword(event.target.value)} required autoComplete="current-password" />
        </label>
        <button className="button danger" type="submit">Delete account</button>
      </form>
    </main>
  );
}
