/**
 * Zero-dependency WebAuthn base64url <-> ArrayBuffer conversion helpers
 * compatible with native navigator.credentials.create() / .get() and go-webauthn.
 */

export interface PublicKeyCredentialDescriptorJSON {
    type: PublicKeyCredentialType;
    id: string;
    transports?: AuthenticatorTransport[];
}

export interface PublicKeyCredentialCreationOptionsJSON {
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
    extensions?: AuthenticationExtensionsClientInputs;
}

export interface CredentialCreationOptionsJSON {
    publicKey: PublicKeyCredentialCreationOptionsJSON;
    mediation?: CredentialMediationRequirement;
}

export interface PublicKeyCredentialRequestOptionsJSON {
    challenge: string;
    timeout?: number;
    rpId?: string;
    allowCredentials?: PublicKeyCredentialDescriptorJSON[];
    userVerification?: UserVerificationRequirement;
    extensions?: AuthenticationExtensionsClientInputs;
}

export interface CredentialRequestOptionsJSON {
    publicKey: PublicKeyCredentialRequestOptionsJSON;
    mediation?: CredentialMediationRequirement;
}

export interface RegistrationCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment?: string;
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
    response: {
        attestationObject: string;
        clientDataJSON: string;
        transports?: string[];
    };
}

export interface AuthenticationCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment?: string;
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
    response: {
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
        userHandle?: string;
    };
}

export function isWebAuthnSupported(): boolean {
    return (
        typeof window !== 'undefined' &&
        typeof window.PublicKeyCredential !== 'undefined' &&
        typeof navigator !== 'undefined' &&
        typeof navigator.credentials !== 'undefined' &&
        typeof navigator.credentials.create === 'function' &&
        typeof navigator.credentials.get === 'function'
    );
}

export function base64urlToBuffer(value: string): ArrayBuffer {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    const binary = globalThis.atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer.slice(0);
}

export function bufferToBase64url(buffer: ArrayBuffer | Uint8Array): string {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return globalThis.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function prepareCreationOptions(
    raw: CredentialCreationOptionsJSON | { options: CredentialCreationOptionsJSON }
): CredentialCreationOptions {
    const container = 'options' in raw && raw.options ? raw.options : (raw as CredentialCreationOptionsJSON);
    const pk = container.publicKey;
    if (!pk || !pk.challenge || !pk.user?.id) {
        throw new Error('Invalid passkey registration options returned by server');
    }

    const publicKey: PublicKeyCredentialCreationOptions = {
        rp: pk.rp,
        user: {
            id: base64urlToBuffer(pk.user.id),
            name: pk.user.name,
            displayName: pk.user.displayName,
        },
        challenge: base64urlToBuffer(pk.challenge),
        pubKeyCredParams: pk.pubKeyCredParams,
        ...(pk.timeout !== undefined ? { timeout: pk.timeout } : {}),
        ...(pk.authenticatorSelection ? { authenticatorSelection: pk.authenticatorSelection } : {}),
        ...(pk.attestation ? { attestation: pk.attestation } : {}),
        ...(pk.extensions ? { extensions: pk.extensions } : {}),
        ...(Array.isArray(pk.excludeCredentials)
            ? {
                  excludeCredentials: pk.excludeCredentials.map((cred) => ({
                      type: cred.type,
                      id: base64urlToBuffer(cred.id),
                      ...(cred.transports ? { transports: cred.transports } : {}),
                  })),
              }
            : {}),
    };

    return {
        publicKey,
        ...(container.mediation ? { mediation: container.mediation } : {}),
    };
}

export function prepareRequestOptions(
    raw: CredentialRequestOptionsJSON | { options: CredentialRequestOptionsJSON }
): CredentialRequestOptions {
    const container = 'options' in raw && raw.options ? raw.options : (raw as CredentialRequestOptionsJSON);
    const pk = container.publicKey;
    if (!pk || !pk.challenge) {
        throw new Error('Invalid passkey authentication options returned by server');
    }

    const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: base64urlToBuffer(pk.challenge),
        ...(pk.timeout !== undefined ? { timeout: pk.timeout } : {}),
        ...(pk.rpId ? { rpId: pk.rpId } : {}),
        ...(pk.userVerification ? { userVerification: pk.userVerification } : {}),
        ...(pk.extensions ? { extensions: pk.extensions } : {}),
        ...(Array.isArray(pk.allowCredentials)
            ? {
                  allowCredentials: pk.allowCredentials.map((cred) => ({
                      type: cred.type,
                      id: base64urlToBuffer(cred.id),
                      ...(cred.transports ? { transports: cred.transports } : {}),
                  })),
              }
            : {}),
    };

    return {
        publicKey,
        ...(container.mediation ? { mediation: container.mediation } : {}),
    };
}

export function serializeRegistrationCredential(
    credential: PublicKeyCredential
): RegistrationCredentialJSON {
    const response = credential.response as AuthenticatorAttestationResponse;
    const transports =
        typeof response.getTransports === 'function' ? response.getTransports() : undefined;

    return {
        id: credential.id,
        rawId: bufferToBase64url(credential.rawId),
        type: credential.type,
        ...(credential.authenticatorAttachment
            ? { authenticatorAttachment: credential.authenticatorAttachment }
            : {}),
        clientExtensionResults:
            typeof credential.getClientExtensionResults === 'function'
                ? credential.getClientExtensionResults()
                : {},
        response: {
            attestationObject: bufferToBase64url(response.attestationObject),
            clientDataJSON: bufferToBase64url(response.clientDataJSON),
            ...(transports && transports.length > 0 ? { transports } : {}),
        },
    };
}

export function serializeAuthenticationCredential(
    credential: PublicKeyCredential
): AuthenticationCredentialJSON {
    const response = credential.response as AuthenticatorAssertionResponse;

    return {
        id: credential.id,
        rawId: bufferToBase64url(credential.rawId),
        type: credential.type,
        ...(credential.authenticatorAttachment
            ? { authenticatorAttachment: credential.authenticatorAttachment }
            : {}),
        clientExtensionResults:
            typeof credential.getClientExtensionResults === 'function'
                ? credential.getClientExtensionResults()
                : {},
        response: {
            authenticatorData: bufferToBase64url(response.authenticatorData),
            clientDataJSON: bufferToBase64url(response.clientDataJSON),
            signature: bufferToBase64url(response.signature),
            ...(response.userHandle && response.userHandle.byteLength > 0
                ? { userHandle: bufferToBase64url(response.userHandle) }
                : {}),
        },
    };
}

export function formatWebAuthnError(err: unknown, fallback: string): string {
    if (err && typeof err === 'object') {
        const axiosMsg = (err as { response?: { data?: { error?: string } } })?.response?.data?.error;
        if (axiosMsg) return axiosMsg;
        const domErr = err as { name?: string; message?: string };
        if (domErr.name === 'NotAllowedError' || domErr.name === 'AbortError') {
            return 'Passkey prompt was canceled or timed out.';
        }
        if (domErr.name === 'InvalidStateError') {
            return 'This authenticator is already registered for your account.';
        }
        if (domErr.name === 'SecurityError') {
            return 'Passkeys require a secure HTTPS (or localhost) origin.';
        }
        if (domErr.message) return domErr.message;
    }
    return fallback;
}
