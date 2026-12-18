import { useEffect, useState } from "react";
import { InlineMessage } from "./InlineMessage";
import styles from "./OfflineBanner.module.css";

export function OfflineBanner() {
  const [offline, setOffline] = useState<boolean>(() =>
    typeof navigator !== "undefined" ? !navigator.onLine : false
  );

  useEffect(() => {
    const handleOnline = () => setOffline(false);
    const handleOffline = () => setOffline(true);
    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, []);

  if (!offline) {
    return null;
  }

  return (
    <div className={styles.wrap} data-print-hide="true">
      <InlineMessage tone="warning" role="status">
        You are offline. Checks will not work until you reconnect.
      </InlineMessage>
    </div>
  );
}
