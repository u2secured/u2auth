export interface ClientOptions {
  baseURL?: string;
}

export interface VerifyResult {
  valid: boolean;
}

export interface PushResult {
  approval_id: string;
  match_number: number;
  status: string;
  expires_at: string;
}

export interface PushStatus {
  approval_id: string;
  status: string;
  reason?: string;
  resolved_at?: string;
}

/**
 * A short-lived code an end user redeems in the U2 Secured app to bind a user
 * identifier to their account.
 */
export interface PairingCode {
  code: string;
  expires_at: string;
}

export interface PushOptions {
  webhook_url?: string;
  ttl?: number;
  /**
   * Collapses a repeated requestPush into the ORIGINAL approval instead of
   * sending the user a second notification. Travels as the Idempotency-Key
   * HTTP header, never in the body.
   *
   * The key must be stable across the retry, so the SDK cannot invent one for
   * you: derive it from whatever identifies the attempt in your system. A nonce
   * rendered into the login form works well, because a double-click and a
   * back-then-resubmit both carry the same one while a fresh page load mints a
   * new one.
   *
   * This is not Stripe-style idempotency: there is no fixed replay window. The
   * server frees the key once the approval is approved, denied or expired, so a
   * genuine retry after that mints a new request rather than replaying the old
   * one. A key held by a live approval for a DIFFERENT request throws
   * U2AuthError with code "IDEMPOTENCY_KEY_REUSED"; one longer than 255
   * characters throws code "INVALID_IDEMPOTENCY_KEY".
   */
  idempotency_key?: string;
  /**
   * The IP address of the person signing in, as YOUR server saw it. Used for
   * the new-country risk check (the `new_country` flag and the new-country
   * policy). Sent in the body as `end_user_ip`, and only when set.
   *
   * Your backend makes this call, not the user, so without it the check sees
   * your server's address. Pass the real client address: behind a load
   * balancer or reverse proxy, the one your trusted proxy configuration
   * resolves (e.g. Express `req.ip` with `trust proxy` set), never a raw
   * X-Forwarded-For header the browser can forge. Must be an IPv4 or IPv6
   * address (a host:port form is accepted); anything else throws U2AuthError
   * with code "INVALID_END_USER_IP".
   */
  end_user_ip?: string;
}

/**
 * A coarse, city-level location for an authentication event. Derived from IP
 * geolocation — never a precise coordinate.
 */
export interface Place {
  city: string;
  region: string;
  country: string;
}

/**
 * The link between this app and one end user, identified by the
 * user_identifier passed to createPairingCode / requestPush.
 * last_auth_at and last_auth_outcome are both null when the enrolment has
 * never authenticated — distinct from a zero time or an empty string.
 */
export interface Enrolment {
  id: string;
  user_identifier: string;
  created_at: string;
  last_auth_at: string | null;
  last_auth_outcome: string | null;
  push_ready: boolean;
}

/**
 * A single authentication attempt recorded against an enrolment. place is a
 * coarse, city-level location — never a coordinate — or null when no
 * location fix was captured for this event.
 */
export interface EnrolmentEvent {
  id: string;
  kind: string;
  outcome: string;
  created_at: string;
  place: Place | null;
  new_country: boolean;
}

/**
 * One page of results from listEnrolments / listEnrolmentEvents.
 * next_cursor is opaque; pass it back verbatim to fetch the next page.
 */
export interface Page<T> {
  items: T[];
  next_cursor: string;
}

/**
 * One row of the app's sign-in log. Fleet fields (city .. clock_skew_seconds)
 * are null on rows that do not carry them, e.g. a push row has no machine.
 * Never contains raw coordinates.
 */
export interface SignInLogEvent {
  id: string;
  occurred_at: string;
  received_at: string;
  user_identifier: string | null;
  local_login: string | null;
  kind: string;
  origin: string | null;
  method: string | null;
  outcome: string;
  reason: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  new_country: boolean;
  source_ip: string | null;
  machine_id: string | null;
  machine_name: string | null;
  service: string | null;
  context: string | null;
  approval_id: string | null;
  seq: number | null;
  gap_count: number | null;
  clock_skew_seconds: number | null;
}

/** One page of the sign-in log. has_more is true when another page is ready. */
export type SignInLogPage = Page<SignInLogEvent> & { has_more: boolean };

/** Optional parameters for listSignInLog. */
export interface ListSignInLogOptions {
  limit?: number;
  cursor?: string;
}

/**
 * Optional parameters for listEnrolments. cursor is opaque and bound to the
 * sort/order that minted it — pass it back verbatim on the next call;
 * replaying it under a different sort/order is rejected.
 */
export interface ListEnrolmentsOptions {
  limit?: number;
  cursor?: string;
  sort?: "created_at" | "user_identifier" | "last_auth_at";
  order?: "asc" | "desc";
  user_identifier?: string;
}

/**
 * Optional parameters for listEnrolmentEvents. cursor is opaque; pass it
 * back verbatim on the next call to page.
 */
export interface ListEnrolmentEventsOptions {
  limit?: number;
  cursor?: string;
}

/**
 * Where a pairing code is in its lifecycle. A code that never existed, and one
 * belonging to another app, both report "expired" — distinguishing them would
 * make the endpoint a probing oracle.
 */
export interface PairingCodeStatus {
  status: "pending" | "redeemed" | "expired";
  enrolment_id?: string;
}

export interface WaitForLinkOptions {
  /** The identifier the code was minted for, used to fetch the enrolment. */
  userIdentifier: string;
  intervalMs?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export class U2AuthError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(`U2Auth API error ${statusCode} ${code}: ${message}`);
    this.name = "U2AuthError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

const DEFAULT_BASE_URL = "https://auth.u2secured.com";

export class U2Auth {
  private readonly apiKey: string;
  private readonly baseURL: string;

  constructor(apiKey: string, opts?: ClientOptions) {
    this.apiKey = apiKey;
    this.baseURL = opts?.baseURL ?? DEFAULT_BASE_URL;
  }

  /**
   * Verify a TOTP code against a shared secret.
   */
  async verifyTOTP(secret: string, code: string): Promise<VerifyResult> {
    return this.post<VerifyResult>("/api/v1/sdk/totp/verify", {
      secret,
      code,
    });
  }

  /**
   * Create a push approval request.
   */
  async requestPush(
    userIdentifier: string,
    context: string,
    opts?: PushOptions
  ): Promise<PushResult> {
    return this.post<PushResult>(
      "/api/v1/sdk/push/request",
      {
        user_identifier: userIdentifier,
        context,
        ...(opts?.webhook_url ? { webhook_url: opts.webhook_url } : {}),
        ...(opts?.ttl ? { ttl: opts.ttl } : {}),
        ...(opts?.end_user_ip ? { end_user_ip: opts.end_user_ip } : {}),
      },
      opts?.idempotency_key
        ? { "Idempotency-Key": opts.idempotency_key }
        : undefined
    );
  }

  /**
   * Get the status of a push approval request.
   */
  async getPushStatus(approvalId: string): Promise<PushStatus> {
    return this.get<PushStatus>(`/api/v1/sdk/push/${approvalId}/status`);
  }

  /**
   * Poll a push approval until it leaves the "pending" state, returning the
   * terminal status. Rejects with an U2AuthError ("WAIT_TIMEOUT") if the
   * approval is still pending after timeoutMs, or ("ABORTED") if the supplied
   * signal is aborted.
   */
  async waitForApproval(
    approvalId: string,
    opts?: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal }
  ): Promise<PushStatus> {
    const intervalMs = opts?.intervalMs ?? 2000;
    const timeoutMs = opts?.timeoutMs ?? 120000;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const status = await this.getPushStatus(approvalId);
      if (status.status !== "pending") return status;
      if (opts?.signal?.aborted) {
        throw new U2AuthError(0, "ABORTED", "wait aborted");
      }
      if (Date.now() >= deadline) {
        throw new U2AuthError(
          0,
          "WAIT_TIMEOUT",
          "timed out waiting for approval"
        );
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }

  /**
   * Mint a pairing code binding userIdentifier — your own opaque id for the
   * user — to whichever account redeems it in the U2 Secured app. Pass the
   * same string to requestPush afterwards.
   */
  async createPairingCode(userIdentifier: string): Promise<PairingCode> {
    return this.post<PairingCode>("/api/v1/sdk/pairing-codes", {
      user_identifier: userIdentifier,
    });
  }

  /**
   * Remove the link between this app and userIdentifier. Rejects with a
   * U2AuthError ("ENROLMENT_NOT_FOUND") if there was no such enrolment.
   */
  async deleteEnrolment(userIdentifier: string): Promise<void> {
    const query = new URLSearchParams({ user_identifier: userIdentifier });
    await this.del(`/api/v1/sdk/enrolments?${query}`);
  }

  /**
   * List the enrolments for this app. The app is resolved from the API
   * key — there is no app_id parameter. limit <= 0 is treated as unset and
   * omitted from the query, same as an empty cursor/sort/order.
   *
   * Rejects with a U2AuthError ("INVALID_LIMIT") if limit is outside
   * 1..100, ("INVALID_SORT") for an unrecognised sort, or
   * ("INVALID_CURSOR") if cursor was minted under a different sort/order.
   */
  async listEnrolments(opts?: ListEnrolmentsOptions): Promise<Page<Enrolment>> {
    const query = new URLSearchParams();
    if (opts?.limit && opts.limit > 0) query.set("limit", String(opts.limit));
    if (opts?.cursor) query.set("cursor", opts.cursor);
    if (opts?.sort) query.set("sort", opts.sort);
    if (opts?.order) query.set("order", opts.order);
    if (opts?.user_identifier) query.set("user_identifier", opts.user_identifier);
    const qs = query.toString();
    return this.get<Page<Enrolment>>(
      `/api/v1/sdk/enrolments${qs ? `?${qs}` : ""}`
    );
  }

  /**
   * List the authentication events recorded for one enrolment. limit <= 0
   * is treated as unset and omitted from the query, same as an empty
   * cursor.
   *
   * Rejects with a U2AuthError ("ENROLMENT_NOT_FOUND") if there is no such
   * enrolment, ("INVALID_LIMIT") if limit is outside 1..100, or
   * ("INVALID_CURSOR") if cursor is malformed or was minted for a
   * different enrolment.
   */
  async listEnrolmentEvents(
    enrolmentId: string,
    opts?: ListEnrolmentEventsOptions
  ): Promise<Page<EnrolmentEvent>> {
    const query = new URLSearchParams();
    if (opts?.limit && opts.limit > 0) query.set("limit", String(opts.limit));
    if (opts?.cursor) query.set("cursor", opts.cursor);
    const qs = query.toString();
    return this.get<Page<EnrolmentEvent>>(
      `/api/v1/sdk/enrolments/${encodeURIComponent(enrolmentId)}/events${
        qs ? `?${qs}` : ""
      }`
    );
  }

  /**
   * Pull the app's sign-in log, oldest first, one page at a time. Persist
   * next_cursor and pass it back to resume; keep going while has_more is true.
   * limit <= 0 and an empty cursor are omitted from the query (default page
   * 500, max 1000). Rows settle for about 30 seconds before they are served.
   *
   * Rejects with a U2AuthError ("INVALID_CURSOR") if cursor is malformed, or
   * ("MACHINE_KEY_NOT_ALLOWED") if called with a machine-bound key — use an
   * app key.
   */
  async listSignInLog(opts?: ListSignInLogOptions): Promise<SignInLogPage> {
    const query = new URLSearchParams();
    if (opts?.limit && opts.limit > 0) query.set("limit", String(opts.limit));
    if (opts?.cursor) query.set("cursor", opts.cursor);
    const qs = query.toString();
    return this.get<SignInLogPage>(
      `/api/v1/sdk/sign-in-log${qs ? `?${qs}` : ""}`
    );
  }

  /**
   * Look up this app's enrolment for one user identifier.
   *
   * Resolves to null when the user is not linked. Deliberately not a rejection:
   * at login "not linked" is the normal answer, and a try/catch on the common
   * path is how integrations end up swallowing real errors too.
   */
  async getEnrolment(userIdentifier: string): Promise<Enrolment | null> {
    const page = await this.listEnrolments({
      user_identifier: userIdentifier,
      limit: 1,
    });
    return page.items.length > 0 ? page.items[0] : null;
  }

  /**
   * Read whether a pairing code is still pending, has been redeemed, or is gone.
   */
  async getPairingCodeStatus(code: string): Promise<PairingCodeStatus> {
    return this.get<PairingCodeStatus>(
      `/api/v1/sdk/pairing-codes/${encodeURIComponent(code)}`
    );
  }

  /**
   * Poll a pairing code until the user redeems it, then resolve with the
   * resulting enrolment. The link half of link-then-push, mirroring
   * waitForApproval so that knowing one means knowing the other.
   *
   * Rejects with U2AuthError "MISSING_USER_IDENTIFIER" if opts is missing or
   * opts.userIdentifier is empty — checked before any request is made. The
   * required non-optional TypeScript field is NOT a runtime check: the type is
   * erased at compile time, this package is published to npm, and a
   * plain-JavaScript caller (or a TS caller with strictNullChecks off, or one
   * passing an `any`-typed or JSON-sourced options object) reaches this method
   * with userIdentifier undefined. Without the guard that undefined flows into
   * getEnrolment -> listEnrolments, where the `if (opts?.user_identifier)`
   * filter is falsy, drops itself from the query, and resolves with the app's
   * FIRST enrolment — another user's — silently, on a login path.
   *
   * Otherwise rejects with "PAIRING_CODE_EXPIRED" if the code lapses first,
   * "LINK_TIMEOUT" after timeoutMs, or "ABORTED" if the signal fires.
   */
  async waitForLink(code: string, opts: WaitForLinkOptions): Promise<Enrolment> {
    if (!opts || !opts.userIdentifier) {
      throw new U2AuthError(
        0,
        "MISSING_USER_IDENTIFIER",
        "waitForLink requires opts.userIdentifier"
      );
    }
    const intervalMs = opts.intervalMs ?? 2000;
    const timeoutMs = opts.timeoutMs ?? 120000;
    const deadline = Date.now() + timeoutMs;

    for (;;) {
      const status = await this.getPairingCodeStatus(code);
      if (status.status === "redeemed") {
        const enrolment = await this.getEnrolment(opts.userIdentifier);
        if (enrolment === null) {
          throw new U2AuthError(
            0,
            "ENROLMENT_NOT_FOUND",
            "pairing code was redeemed but no enrolment was found for this identifier"
          );
        }
        return enrolment;
      }
      if (status.status === "expired") {
        throw new U2AuthError(0, "PAIRING_CODE_EXPIRED", "pairing code expired before it was redeemed");
      }
      if (opts.signal?.aborted) {
        throw new U2AuthError(0, "ABORTED", "wait aborted");
      }
      if (Date.now() >= deadline) {
        throw new U2AuthError(0, "LINK_TIMEOUT", "timed out waiting for the pairing code to be redeemed");
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }

  /**
   * extraHeaders is spread last but cannot clobber auth: an empty value is
   * dropped by the caller, and the server distinguishes a present-but-blank
   * Idempotency-Key from an absent one.
   */
  private async post<T>(
    path: string,
    body: unknown,
    extraHeaders?: Record<string, string>
  ): Promise<T> {
    const response = await fetch(`${this.baseURL}${path}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
        ...(extraHeaders ?? {}),
      },
      body: JSON.stringify(body),
    });
    return this.handleResponse<T>(response);
  }

  private async get<T>(path: string): Promise<T> {
    const response = await fetch(`${this.baseURL}${path}`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
      },
    });
    return this.handleResponse<T>(response);
  }

  /**
   * DELETE with no response body. Kept separate from handleResponse, which
   * always parses JSON — a 204 carries an empty body and would fail there.
   */
  private async del(path: string): Promise<void> {
    const response = await fetch(`${this.baseURL}${path}`, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
      },
    });
    if (response.ok) return;

    const text = await response.text();
    let code = "UNKNOWN";
    let message = text || "Unknown error";
    try {
      const parsed = JSON.parse(text) as {
        error?: { code?: string; message?: string };
      };
      code = parsed?.error?.code ?? code;
      message = parsed?.error?.message ?? message;
    } catch {
      /* non-JSON error body — keep the raw text as the message */
    }
    throw new U2AuthError(response.status, code, message);
  }

  private async handleResponse<T>(response: Response): Promise<T> {
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`U2Auth: invalid JSON response: ${text}`);
    }

    if (!response.ok) {
      const err = parsed as {
        error?: { code?: string; message?: string };
      };
      throw new U2AuthError(
        response.status,
        err?.error?.code ?? "UNKNOWN",
        err?.error?.message ?? "Unknown error"
      );
    }

    return parsed as T;
  }
}
