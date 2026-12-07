export interface PublicKeyCredentialDescriptorJSON {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

export interface WebAuthnRegistrationOptionsJSON {
  rp: PublicKeyCredentialRpEntity;
  user: {
    id: string;
    name: string;
    displayName: string;
  };
  challenge: string;
  pubKeyCredParams: PublicKeyCredentialParameters[];
  timeout?: number;
  excludeCredentials?: PublicKeyCredentialDescriptorJSON[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: AttestationConveyancePreference;
  hints?: string[];
}

export interface WebAuthnAuthenticationOptionsJSON {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: PublicKeyCredentialDescriptorJSON[];
  userVerification?: UserVerificationRequirement;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials)
  );
}

export function webAuthnErrorMessage(error: unknown): string {
  if (error instanceof DOMException) {
    if (error.name === "NotAllowedError") {
      return "Security key prompt was cancelled or timed out.";
    }
    if (error.name === "InvalidStateError") {
      return "This security key is already registered.";
    }
    if (error.name === "NotSupportedError") {
      return "Your browser or device does not support this security key.";
    }
    if (error.message.toLowerCase().includes("already pending")) {
      return "A security key request is already pending in this browser (check other open tabs or system dialogs) and try again.";
    }
    return error.message || "Security key operation failed.";
  }
  if (error instanceof Error) return error.message;
  return "Security key operation failed.";
}

export async function createWebAuthnCredential(
  options: WebAuthnRegistrationOptionsJSON,
): Promise<RegistrationResponseJSON> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn is not supported in this browser.");
  }

  const createOptions = PublicKeyCredential.parseCreationOptionsFromJSON(options);
  const credential = await navigator.credentials.create({ publicKey: createOptions });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("No credential returned by authenticator.");
  }

  return credential.toJSON() as RegistrationResponseJSON;
}

export async function getWebAuthnCredential(
  options: WebAuthnAuthenticationOptionsJSON,
  additionalOptions: Omit<CredentialRequestOptions, "publicKey"> = {}
): Promise<AuthenticationResponseJSON> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn is not supported in this browser.");
  }

  const authenticationOptions = PublicKeyCredential.parseRequestOptionsFromJSON(options);
  const credential = await navigator.credentials.get({ publicKey: authenticationOptions, ...additionalOptions });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("No credential returned by authenticator.");
  }

  return credential.toJSON() as AuthenticationResponseJSON;
}
