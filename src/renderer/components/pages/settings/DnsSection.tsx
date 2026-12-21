import { Globe } from "lucide-react";
import { useEffect, useState } from "react";
import type { AppSettings } from "../../../../shared/types.js";
import { validateDohUrl } from "../../../../shared/validation.js";
import { Card, CardHeader, Field, TextInput } from "../../ui/index.js";
import { sectionElementId } from "./settings-model.js";
import { SettingToggle } from "./SettingToggle.js";
import type { SettingsSaver } from "./useSettingsSaver.js";

/**
 * How names are resolved while the tunnel is up: the switch, and the
 * DNS-over-HTTPS endpoint it uses.
 *
 * The endpoint is saved when the field is left (or Enter is pressed) rather
 * than on every keystroke: half-typed URLs are not settings, and a saved
 * endpoint is handed straight to a running session.
 */
export function DnsSection({ settings, save }: { settings: AppSettings; save: SettingsSaver["save"] }): JSX.Element {
  const [draft, setDraft] = useState(settings.dohUrl);

  // A save that landed elsewhere (a failed save reloading the snapshot, a
  // second window) puts the stored value back in the field.
  useEffect(() => {
    setDraft(settings.dohUrl);
  }, [settings.dohUrl]);

  const trimmed = draft.trim();
  const edited = trimmed !== settings.dohUrl;
  const validation = validateDohUrl(trimmed);
  const error = edited && !validation.ok ? validation.message : undefined;

  const commit = (): void => {
    if (!validation.ok || !edited) {
      return;
    }
    save({ dohUrl: trimmed });
  };

  return (
    <Card id={sectionElementId("dns")} className="st-section" rise={3} aria-labelledby="st-dns-h" tabIndex={-1}>
      <CardHeader
        level={2}
        titleId="st-dns-h"
        icon={Globe}
        title="DNS"
        sub="How names are resolved while the tunnel is up."
      />

      <div className="st-toggles">
        <SettingToggle
          title="Resolve DNS over HTTPS"
          label="Resolve DNS over HTTPS"
          description={
            <>
              Sends DNS queries to the endpoint below over an encrypted connection, instead of to the resolver your network handed out. If the
              endpoint cannot be reached, queries fall back to that resolver, so a blocked endpoint costs privacy for a moment rather than the
              connection.
            </>
          }
          checked={settings.dohEnabled}
          onCheckedChange={(checked) => save({ dohEnabled: checked })}
        />
      </div>

      <Field
        label="DNS-over-HTTPS endpoint"
        error={error}
        disabled={!settings.dohEnabled}
        hint={
          <>
            An https:// address, for example <span className="mono">https://1.1.1.1/dns-query</span>. Used by the TUN adapter and by Xray; a connected
            session picks the change up at once.
          </>
        }
      >
        <TextInput
          mono
          value={draft}
          placeholder="https://1.1.1.1/dns-query"
          onChange={(event) => setDraft(event.target.value)}
          onBlur={commit}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              commit();
            } else if (event.key === "Escape") {
              event.preventDefault();
              setDraft(settings.dohUrl);
            }
          }}
        />
      </Field>
    </Card>
  );
}
