import type { CreationChallenge, RequestChallenge } from '../api/types.js';

function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function bufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Translates a WebAuthn failure into a user-facing source string. */
export function passkeyErrorKey(
  error: unknown,
  action: 'register' | 'login',
): string {
  if (typeof DOMException !== 'undefined' && error instanceof DOMException) {
    switch (error.name) {
      case 'NotAllowedError':
        return 'El dispositivo canceló o no permitió la passkey. Comprueba que tiene bloqueo de pantalla y vuelve a intentarlo.';
      case 'SecurityError':
        return 'El origen no coincide con el dominio de la passkey. Abre la consola en https://neoid.home.arpa/app/.';
      case 'InvalidStateError':
        return 'Esta passkey ya está registrada en este dispositivo.';
      case 'NotSupportedError':
        return 'Este navegador o dispositivo no admite passkeys.';
      case 'AbortError':
        return 'Cancelaste la operación de passkey.';
      default:
        break;
    }
  }
  if (error instanceof Error && error.message.includes('cancelled')) {
    return 'Cancelaste la operación de passkey.';
  }
  return action === 'register'
    ? 'No se pudo registrar la passkey. Inténtalo de nuevo.'
    : 'No se pudo verificar con passkey. Inténtalo de nuevo.';
}

/** Whether the current browser exposes the WebAuthn credential APIs. */
export function webauthnAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  );
}

export function creationOptionsFromJson(
  json: CreationChallenge,
): PublicKeyCredentialCreationOptions {
  return {
    ...json,
    challenge: base64UrlToBytes(json.challenge),
    user: {
      ...json.user,
      id: base64UrlToBytes(json.user.id),
    },
    excludeCredentials: json.excludeCredentials?.map((credential) => ({
      ...credential,
      id: base64UrlToBytes(credential.id),
      transports: credential.transports as AuthenticatorTransport[] | undefined,
    })),
  } as unknown as PublicKeyCredentialCreationOptions;
}

export function requestOptionsFromJson(
  json: RequestChallenge,
): PublicKeyCredentialRequestOptions {
  return {
    ...json,
    challenge: base64UrlToBytes(json.challenge),
    allowCredentials: json.allowCredentials?.map((credential) => ({
      ...credential,
      id: base64UrlToBytes(credential.id),
      transports: credential.transports as AuthenticatorTransport[] | undefined,
    })),
  } as unknown as PublicKeyCredentialRequestOptions;
}

function credentialToJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAttestationResponse &
    Partial<AuthenticatorAssertionResponse>;
  const base = {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
  };
  if (typeof response.attestationObject !== 'undefined') {
    return {
      ...base,
      response: {
        clientDataJSON: bufferToBase64Url(response.clientDataJSON),
        attestationObject: bufferToBase64Url(response.attestationObject),
        transports: response.getTransports?.() ?? [],
      },
    };
  }
  return {
    ...base,
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      authenticatorData: bufferToBase64Url(response.authenticatorData as ArrayBuffer),
      signature: bufferToBase64Url(response.signature as ArrayBuffer),
      userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : null,
    },
  };
}

/** Runs `navigator.credentials.create` and returns the serialized credential. */
export async function createPasskey(json: CreationChallenge): Promise<unknown> {
  const credential = (await navigator.credentials.create({
    publicKey: creationOptionsFromJson(json),
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error('passkey creation cancelled');
  return credentialToJson(credential);
}

/** Runs `navigator.credentials.get` and returns the serialized assertion. */
export async function getPasskey(json: RequestChallenge): Promise<unknown> {
  const credential = (await navigator.credentials.get({
    publicKey: requestOptionsFromJson(json),
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error('passkey authentication cancelled');
  return credentialToJson(credential);
}
