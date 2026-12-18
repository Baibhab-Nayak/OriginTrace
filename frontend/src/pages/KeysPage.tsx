import { useCallback, useEffect, useState } from "react";
import { getKey, listKeys } from "../api/endpoints";
import type { KeySummary } from "../api/types";
import { Button } from "../components/Button";
import { CodeValue } from "../components/CodeValue";
import { CopyButton } from "../components/CopyButton";
import { InlineMessage } from "../components/InlineMessage";
import { Skeleton } from "../components/Skeleton";
import { StatusPill } from "../components/StatusPill";
import { downloadText, keyFilename } from "../lib/download";
import { formatTimestamp } from "../lib/format";
import styles from "./KeysPage.module.css";

interface KeyDetailState {
  loading: boolean;
  pem?: string;
  error?: string;
}

export function KeysPage() {
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [details, setDetails] = useState<Record<string, KeyDetailState>>({});

  const loadList = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const res = await listKeys({ signal });
      setKeys(res.keys);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setError("Could not load public keys.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [loadList]);

  async function handleShowPem(keyId: string) {
    setDetails((prev) => ({ ...prev, [keyId]: { loading: true } }));
    try {
      const info = await getKey(keyId);
      setDetails((prev) => ({
        ...prev,
        [keyId]: { loading: false, pem: info.public_key_pem },
      }));
    } catch {
      setDetails((prev) => ({
        ...prev,
        [keyId]: {
          loading: false,
          error: "Could not load public key PEM.",
        },
      }));
    }
  }

  return (
    <div className={styles.page}>
      <h1 className={styles.title}>Public keys</h1>
      <p className={styles.lead}>
        Provenance records on this server are signed with Ed25519 keys. These
        public keys let anyone verify a record independently without trusting
        this website.
      </p>

      {loading && (
        <div className={styles.skeletons} aria-busy="true">
          <Skeleton height="4.5rem" />
          <Skeleton height="4.5rem" />
        </div>
      )}

      {!loading && error && (
        <InlineMessage tone="error" role="alert">
          <div className={styles.errorRow}>
            <span>{error}</span>
            <Button variant="secondary" onClick={() => void loadList()}>
              Try again
            </Button>
          </div>
        </InlineMessage>
      )}

      {!loading && !error && keys.length === 0 && (
        <p className={styles.empty}>No signing keys have been registered yet.</p>
      )}

      {!loading && !error && keys.length > 0 && (
        <ul className={styles.list}>
          {keys.map((item) => {
            const detail = details[item.key_id];
            return (
              <li key={item.key_id} className={styles.card}>
                <div className={styles.row}>
                  <div className={styles.meta}>
                    <CodeValue value={item.key_id} />
                    <StatusPill
                      tone={item.status === "active" ? "info" : "neutral"}
                      label={item.status === "active" ? "Active" : "Retired"}
                    />
                    <span className={styles.date}>
                      {formatTimestamp(item.created_at)}
                    </span>
                  </div>
                  {!detail?.pem && (
                    <Button
                      variant="secondary"
                      loading={Boolean(detail?.loading)}
                      onClick={() => void handleShowPem(item.key_id)}
                    >
                      Show public key
                    </Button>
                  )}
                </div>

                {item.status === "retired" && (
                  <p className={styles.retiredNote}>
                    A retired key no longer signs new records. Records it signed
                    before retirement still verify.
                  </p>
                )}

                {detail?.error && (
                  <InlineMessage tone="error" role="alert">
                    {detail.error}
                  </InlineMessage>
                )}

                {detail?.pem && (
                  <div className={styles.pemBlock}>
                    <pre
                      tabIndex={0}
                      aria-label="Public key PEM"
                      className={styles.pemPre}
                    >
                      {detail.pem}
                    </pre>
                    <div className={styles.pemActions}>
                      <CopyButton value={detail.pem} label="Copy PEM" />
                      <Button
                        variant="secondary"
                        onClick={() =>
                          downloadText(
                            keyFilename(item.key_id),
                            detail.pem ?? "",
                            "application/x-pem-file"
                          )
                        }
                      >
                        Download .pem
                      </Button>
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
