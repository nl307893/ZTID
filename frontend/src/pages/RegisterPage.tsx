import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { apiErrorMessage, API_ORIGIN } from "../api/client";
import { useAuth } from "../auth/AuthContext";

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (Array.from(password).length < 15) {
      setError("Password must be at least 15 characters");
      return;
    }
    if (Array.from(password).length > 128) {
      setError("Password must be at most 128 characters");
      return;
    }
    setError("");
    setPending(true);
    try {
      await register({
        email,
        password,
        first_name: firstName,
        last_name: lastName,
      });
      navigate("/tickets");
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="auth-layout">
      <form className="card stack" onSubmit={handleSubmit}>
        <h1>Create a client account</h1>
        <label>
          First name
          <input
            value={firstName}
            onChange={(event) => setFirstName(event.target.value)}
            required
            maxLength={100}
          />
        </label>
        <label>
          Last name
          <input
            value={lastName}
            onChange={(event) => setLastName(event.target.value)}
            required
            maxLength={100}
          />
        </label>
        <label>
          Email
          <input
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
            maxLength={255}
            autoComplete="email"
          />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            minLength={15}
            maxLength={128}
            autoComplete="new-password"
          />
        </label>
        {error && <p className="error">{error}</p>}
        <button className="button" type="submit" disabled={pending}>
          {pending ? "Creating…" : "Create account"}
        </button>
        <a className="button" href={`${API_ORIGIN}/api/auth/google/start`}>
          Continue with Google
        </a>
        <p className="muted">
          Already registered? <Link to="/login">Sign in</Link>
        </p>
      </form>
    </main>
  );
}
