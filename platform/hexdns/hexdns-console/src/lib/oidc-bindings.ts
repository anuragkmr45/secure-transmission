export interface OIDCBindingFormState {
  subject: string;
  userId: string;
}

export interface OIDCBindingCreatePayload {
  subject: string;
  userId: string;
}

export function oidcBindingFormToPayload(
  form: OIDCBindingFormState,
): { payload: OIDCBindingCreatePayload } | { error: string } {
  const subject = form.subject.trim();
  const userId = form.userId.trim();
  if (subject.length === 0 || subject.length > 512 || hasControlCharacter(subject)) {
    return { error: "OIDC subject must be 1 to 512 non-control characters." };
  }
  if (userId.length === 0 || userId.length > 128 || hasControlCharacter(userId)) {
    return { error: "Select the current authenticated user before creating a binding." };
  }
  return { payload: { subject, userId } };
}

function hasControlCharacter(value: string) {
  return Array.from(value).some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}
