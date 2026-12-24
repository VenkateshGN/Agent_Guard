import { useCallback, useEffect, useState } from "react";

import { isAbortError } from "../api/client";
import type { ReviewerCredentials } from "../api/types";
import { useAuth } from "./useAuth";

export interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: unknown;
  reload: () => void;
}

export function useDashboardQuery<T>(
  fetcher: (credentials: ReviewerCredentials, signal: AbortSignal) => Promise<T>,
  deps: readonly unknown[],
): AsyncState<T> {
  const { credentials, refreshTick, handleApiError, setConnectionState } = useAuth();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<unknown>(null);
  const [localTick, setLocalTick] = useState(0);

  const reload = useCallback(() => {
    setLocalTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    if (!credentials) {
      setData(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError(null);

    fetcher(credentials, controller.signal)
      .then((result) => {
        if (cancelled) return;
        setData(result);
        setConnectionState("connected");
      })
      .catch((err) => {
        if (cancelled || isAbortError(err)) return;
        setError(err);
        handleApiError(err);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [credentials, refreshTick, localTick, ...deps]);

  return { data, loading, error, reload };
}
