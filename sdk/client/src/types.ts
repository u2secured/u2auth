export type ApprovalAction = "approved" | "denied";

export interface PendingApproval {
  approval_id: string;
  app_name: string;
  context: string;
  /**
   * How many digits to ask the user for (2: the server draws 10-99). The
   * approval carries no number and no candidates: show an entry with this many
   * digits, and pass what the user types as `selectedNumber`. Any other number
   * denies the approval (`wrong_number`), so do not let a partial entry submit.
   */
  digits: number;
  /** A risk policy stepped this sign-in up. Informational: entry is the same. */
  step_up?: boolean;
  new_device: boolean;
  expires_at: string;
  created_at: string;
}

export interface RespondOptions {
  /** The number the user typed: required to approve, ignored on deny. */
  selectedNumber?: number;
  location?: {
    lat: number;
    lng: number;
    accuracy: number;
  };
}

export interface ClientConfig {
  baseUrl: string;
  getAccessToken: () => string | Promise<string>;
  deviceId?: string;
}
