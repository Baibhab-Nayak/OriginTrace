import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import * as endpoints from "../api/endpoints";
import type { MyRecordsPage } from "../api/types";
import { Button } from "../components/Button";
import { CopyButton } from "../components/CopyButton";
import { InlineMessage } from "../components/InlineMessage";
import { Pagination } from "../components/Pagination";
import { Select } from "../components/Select";
import { Skeleton } from "../components/Skeleton";
import { StatusPill } from "../components/StatusPill";
import { TextField } from "../components/TextField";
import { describeApiError } from "../lib/errors";
import { formatTimestamp, shortHash } from "../lib/format";
import { relationshipLabel } from "../lib/relationships";
import styles from "./RecordsPage.module.css";

const PAGE_SIZE = 20;

const RELATIONSHIP_OPTIONS = [
  { value: "", label: "All relationships" },
  { value: "original", label: "Original" },
  { value: "edit", label: "Edit" },
  { value: "crop", label: "Crop" },
  { value: "resize", label: "Resize" },
  { value: "composite", label: "Composite" },
  { value: "ai_edit", label: "AI edit" },
  { value: "other", label: "Other" },
] as const;

function parsePageParam(raw: string | null): number {
  if (!raw || !/^\d+$/.test(raw)) return 1;
  const num = Number.parseInt(raw, 10);
  return num >= 1 ? num : 1;
}

export function RecordsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const page = parsePageParam(searchParams.get("page"));
  const qParam = searchParams.get("q") ?? "";
  const relParam = searchParams.get("relationship") ?? "";

  const [qInput, setQInput] = useState(qParam);
  const [data, setData] = useState<MyRecordsPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | undefined>();
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    setQInput(qParam);
  }, [qParam]);

  useEffect(() => {
    if (qInput === qParam) return;
    const id = window.setTimeout(() => {
      const next = new URLSearchParams(searchParams);
      if (qInput.trim()) {
        next.set("q", qInput.trim());
      } else {
        next.delete("q");
      }
      next.delete("page");
      setSearchParams(next, { replace: true });
    }, 300);
    return () => window.clearTimeout(id);
  }, [qInput, qParam, searchParams, setSearchParams]);

  const load = useCallback(
    (
      targetPage: number,
      qVal: string,
      relVal: string,
      signal?: AbortSignal
    ) => {
      setLoading(true);
      setErrorMsg(undefined);
      endpoints
        .listMyRecords(
          {
            limit: PAGE_SIZE,
            offset: (targetPage - 1) * PAGE_SIZE,
            q: qVal || undefined,
            relationship: relVal || undefined,
          },
          { signal }
        )
        .then((res) => {
          if (signal?.aborted) return;
          const totalPages = Math.max(1, Math.ceil(res.total / PAGE_SIZE));
          if (res.total > 0 && targetPage > totalPages) {
            const next = new URLSearchParams(searchParams);
            next.set("page", String(totalPages));
            navigate(`/records?${next.toString()}`, { replace: true });
            return;
          }
          setData(res);
        })
        .catch((err) => {
          const described = describeApiError(err);
          if (described) setErrorMsg(described.message);
        })
        .finally(() => {
          if (!signal?.aborted) setLoading(false);
        });
    },
    [navigate, searchParams]
  );

  useEffect(() => {
    const controller = new AbortController();
    load(page, qParam, relParam, controller.signal);
    return () => controller.abort();
  }, [page, qParam, relParam, reloadKey, load]);

  const hasFilters = Boolean(qParam || relParam);
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <h1>My records</h1>
          <p>
            Browse the provenance records and derived versions you have
            registered.
          </p>
        </div>
        <Button as="link" to="/register" variant="primary">
          Register a file
        </Button>
      </div>

      <div className={styles.filters}>
        <TextField
          label="Fingerprint starts with"
          value={qInput}
          onChange={(e) => setQInput(e.target.value)}
          placeholder="e.g. a1b2c3"
        />
        <Select
          label="Relationship"
          options={RELATIONSHIP_OPTIONS}
          value={relParam}
          onChange={(e) => {
            const next = new URLSearchParams(searchParams);
            if (e.target.value) {
              next.set("relationship", e.target.value);
            } else {
              next.delete("relationship");
            }
            next.delete("page");
            setSearchParams(next, { replace: true });
          }}
        />
      </div>

      {loading && (
        <ul className={styles.list} aria-label="Loading records">
          {[0, 1, 2].map((idx) => (
            <li key={idx} className={styles.row}>
              <Skeleton width="70%" height="1.5rem" />
            </li>
          ))}
        </ul>
      )}

      {!loading && errorMsg && (
        <InlineMessage tone="error" role="alert">
          <p>{errorMsg}</p>
          <Button
            variant="secondary"
            onClick={() => setReloadKey((k) => k + 1)}
          >
            Try again
          </Button>
        </InlineMessage>
      )}

      {!loading && !errorMsg && data && data.items.length === 0 && (
        <div className={styles.empty}>
          {hasFilters ? (
            <>
              <p>No records match your search.</p>
              <Button
                variant="secondary"
                onClick={() => {
                  setQInput("");
                  setSearchParams({}, { replace: true });
                }}
              >
                Clear search
              </Button>
            </>
          ) : (
            <>
              <p>You have not registered any files yet.</p>
              <Button as="link" to="/register" variant="primary">
                Register a file
              </Button>
            </>
          )}
        </div>
      )}

      {!loading && !errorMsg && data && data.items.length > 0 && (
        <>
          <p className={styles.count}>{data.total} records</p>
          <ul className={styles.list}>
            {data.items.map((item) => {
              const short = shortHash(item.file_sha256);
              return (
                <li key={item.record_id} className={styles.row}>
                  <div className={styles.meta}>
                    <span className={styles.date}>
                      {formatTimestamp(item.registered_at)}
                    </span>
                    <StatusPill
                      tone="info"
                      label={relationshipLabel(item.relationship)}
                    />
                    <span className={styles.muted}>
                      {item.registered_by || "Not shown"}
                    </span>
                    <span className={styles.muted}>{item.mime_type}</span>
                    <code className={styles.hash}>{short}</code>
                  </div>
                  <div className={styles.actions}>
                    <CopyButton
                      value={item.file_sha256}
                      aria-label={`Copy fingerprint ${short}`}
                    />
                    <Link
                      to={`/records/${item.record_id}`}
                      aria-label={`View record ${short}`}
                    >
                      View
                    </Link>
                  </div>
                </li>
              );
            })}
          </ul>

          {data.total > PAGE_SIZE && (
            <Pagination
              currentPage={page}
              totalPages={totalPages}
              hrefForPage={(p) => `/records?page=${p}`}
            />
          )}
        </>
      )}
    </div>
  );
}
