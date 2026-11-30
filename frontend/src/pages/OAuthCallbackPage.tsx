import { useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { apiErrorMessage } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { homePath } from "../auth/jwt";

export function OAuthCallbackPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { exchangeGoogleCode } = useAuth();
  const [error, setError] = useState("");
  const exchangeStarted = useRef(false);

  useEffect(() => {
    const code = searchParams.get("code");
    if (!code) {
      setError("Google login was cancelled or the exchange code is missing.");
      return;
    }
    if (exchangeStarted.current) {
      return;
    }

    exchangeStarted.current = true;
    void exchangeGoogleCode(code)
      .then((result) => {
        if ("mfa_required" in result) {
          navigate("/login", {
            replace: true,
            state: { challengeId: result.challenge_id, methods: result.methods },
          });
          return;
        }
        navigate(homePath(result.role), { replace: true });
      })
      .catch((submitError) => setError(apiErrorMessage(submitError)));
  }, [exchangeGoogleCode, navigate, searchParams]);

  if (error) return <main className="page"><p className="error">{error}</p></main>;
  return <main className="page"><p className="page-message">Completing Google sign-in…</p></main>;
}
