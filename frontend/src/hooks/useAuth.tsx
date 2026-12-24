import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { ApiError } from "../api/client";
import { dashboardApi } from "../api/dashboard";
import type { ReviewerCredentials } from "../api/types";

export type ConnectionState = "checking" | "connected" | "degraded" | "offline" | "unconfigured";

interface AuthContextValue {
  /** Strictly in-memory session credentials; never written to localStorage/sessionStorage/URL. */
  credentials: ReviewerCredentials | null;
  isAuthenticated: boolean;
  connectionState: ConnectionState;
  lastError: string | null;
  refreshTick: number;
  login: (reviewerKey: string, reviewerId: string) => Promise<void>;
  logout: (reason?: string) => void;
  setConnectionState: (state: ConnectionState) => void;
  handleApiError: (error: unknown) => void;
  triggerRefresh: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [credentials, setCredentials] = useState<ReviewerCredentials | null>(null);
  const [connectionState, setConnectionState] = useState<ConnectionState>("checking");
  const [lastError, setLastError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const logout = useCallback((reason?: string) => {
    setCredentials(null);
    setLastError(reason ?? null);
  }, []);

  const login = useCallback(async (reviewerKey: string, reviewerId: string) => {
    const trimmedKey = reviewerKey.trim();
    const trimmedId = reviewerId.trim();
    const candidate: ReviewerCredentials = {
      reviewerKey: trimmedKey,
      reviewerId: trimmedId,
    };

    try {
      await dashboardApi.getOverview(candidate);
      setCredentials(candidate);
      setConnectionState("connected");
      setLastError(null);
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.kind === "config") {
          setConnectionState("unconfigured");
        } else if (error.kind === "network") {
          setConnectionState("offline");
        } else if (error.kind === "server") {
          setConnectionState("degraded");
        }
      }
      throw error;
    }
  }, []);

  const handleApiError = useCallback(
    (error: unknown) => {
      if (!(error instanceof ApiError)) return;
      if (error.kind === "auth") {
        setCredentials(null);
        setLastError("Your reviewer session was rejected (401). Please sign in again.");
      } else if (error.kind === "config") {
        setConnectionState("unconfigured");
      } else if (error.kind === "network") {
        setConnectionState("offline");
      } else if (error.kind === "server") {
        setConnectionState("degraded");
      }
    },
    [],
  );

  const triggerRefresh = useCallback(() => {
    setRefreshTick((prev) => prev + 1);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      credentials,
      isAuthenticated: credentials !== null,
      connectionState,
      lastError,
      refreshTick,
      login,
      logout,
      setConnectionState,
      handleApiError,
      triggerRefresh,
    }),
    [
      credentials,
      connectionState,
      lastError,
      refreshTick,
      login,
      logout,
      handleApiError,
      triggerRefresh,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return ctx;
}
