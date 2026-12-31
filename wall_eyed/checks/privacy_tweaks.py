# checks.privacy_tweaks - read-only privacy/telemetry posture (ShutUp10-style).
#
# Declarative catalog: one row per Windows privacy setting, read through winreg.
# This check NEVER writes; it only reports hardened vs not.
from __future__ import annotations

from ..report import Finding

try:
    import winreg
except ImportError:  # non-Windows
    winreg = None

BS = chr(92)


def P(*parts):
    return BS.join(parts)


# (id, label, hive, path, value_name, kind, hardened, what, cost)
CATALOG = (
    ("advertising_id", "advertising ID", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "AdvertisingInfo"), "Enabled", "dword", (0,), "apps may use a per-user advertising identifier", ""),
    ("suggested_content", "suggested content in Settings", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SubscribedContent-338388Enabled", "dword", (0,), "Windows shows suggested content in Settings", ""),
    ("silent_app_install", "silent suggested app installs", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SilentInstalledAppsEnabled", "dword", (0,), "Windows silently installs promoted apps", ""),
    ("settings_suggestions", "Settings app suggestions", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SystemPaneSuggestionsEnabled", "dword", (0,), "suggestions appear in the Settings app", ""),
    ("preinstalled_apps", "pre-installed app suggestions", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "PreInstalledAppsEnabled", "dword", (0,), "Windows may pre-install promoted apps", ""),
    ("oem_preinstalled", "OEM pre-installed app offers", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "OemPreInstalledAppsEnabled", "dword", (0,), "vendor-flagged app offers may be delivered", ""),

    ("suggested_338393", "suggested content (338393)", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SubscribedContent-338393Enabled", "dword", (0,), "suggested content subscription is enabled", ""),
    ("suggested_353694", "suggested content (353694)", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SubscribedContent-353694Enabled", "dword", (0,), "suggested content subscription is enabled", ""),
    ("suggested_353696", "suggested content (353696)", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "SubscribedContent-353696Enabled", "dword", (0,), "suggested content subscription is enabled", ""),
    ("lock_screen_spotlight", "Windows Spotlight lock screen", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "RotatingLockScreenEnabled", "dword", (0,), "Spotlight rotates lock-screen images from the cloud", "disables Spotlight images (cosmetic)"),
    ("lock_screen_overlay", "lock screen Spotlight overlay", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "ContentDeliveryManager"), "RotatingLockScreenOverlayEnabled", "dword", (0,), "Spotlight overlay shows tips and ads on the lock screen", "disables the overlay (cosmetic)"),
    ("scoobe", "post-update setup suggestions", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "UserProfileEngagement"), "ScoobeSystemSettingEnabled", "dword", (0,), "Windows offers setup suggestions after an update", ""),
    ("start_track_docs", "Start menu tracks documents", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "Explorer", "Advanced"), "Start_TrackDocs", "dword", (0,), "Start menu keeps a recent-documents history", ""),
    ("start_track_progs", "Start menu tracks programs", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "Explorer", "Advanced"), "Start_TrackProgs", "dword", (0,), "Start menu tracks most-used programs", ""),
    ("sync_provider_notifications", "OneDrive sync provider notifications", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "Explorer", "Advanced"), "ShowSyncProviderNotifications", "dword", (0,), "Explorer shows sync-provider notifications", ""),
    ("tailored_experiences", "tailored experiences", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "Privacy"), "TailoredExperiencesWithDiagnosticDataEnabled", "dword", (0,), "Microsoft personalizes tips and offers from diagnostic data", ""),
    ("location_consent", "location permission", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "CapabilityAccessManager", "ConsentStore", "location"), "Value", "sz", ("deny",), "apps may use device location", "apps lose location access"),
    ("notification_access", "notification access", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "CapabilityAccessManager", "ConsentStore", "userNotificationListener"), "Value", "sz", ("deny",), "apps may read your notifications via the notification listener", "notification-listener apps lose access"),
    ("activity_feed", "activity history (feed)", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "System"), "EnableActivityFeed", "dword", (0,), "the activity feed is enabled", ""),
    ("activity_publish", "activity history (publish)", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "System"), "PublishUserActivities", "dword", (0,), "your activities are published to the feed", ""),
    ("activity_upload", "activity history (upload)", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "System"), "UploadUserActivities", "dword", (0,), "your activities are uploaded to Microsoft", ""),
    ("activity_consent", "activity capability", "HKCU", P("SOFTWARE", "Microsoft", "Windows", "CurrentVersion", "CapabilityAccessManager", "ConsentStore", "activity"), "Value", "sz", ("deny",), "apps may access the activity capability", "apps lose the activity capability"),
    ("text_collection", "inking and typing text collection", "HKCU", P("SOFTWARE", "Microsoft", "InputPersonalization"), "RestrictImplicitTextCollection", "dword", (1,), "typing text is collected", ""),
    ("ink_collection", "inking and typing ink collection", "HKCU", P("SOFTWARE", "Microsoft", "InputPersonalization"), "RestrictImplicitInkCollection", "dword", (1,), "inking data is collected", ""),
    ("allow_telemetry", "diagnostic data level", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "DataCollection"), "AllowTelemetry", "dword", (0,), "diagnostic data level is not at the minimum", "Home/Pro treat 0 as 1 (Required); 0 is honoured only on Enterprise/Education/Server"),
    ("cloud_consumer", "consumer account state content", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "CloudContent"), "DisableConsumerAccountStateContent", "dword", (1,), "consumer account state content may be fetched", ""),
    ("cloud_optimized", "cloud optimized content", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "CloudContent"), "DisableCloudOptimizedContent", "dword", (1,), "Windows may use cloud-optimized content (default when policy is not set)", ""),
    ("diagtrack", "DiagTrack telemetry service", "HKLM", P("SYSTEM", "CurrentControlSet", "Services", "DiagTrack"), "Start", "dword", (4,), "the Connected User Experiences and Telemetry service may start", "disabling it stops update-failure telemetry and support diagnostics; a feature update can re-enable it"),
    ("wap_push", "WAP Push Message Routing service", "HKLM", P("SYSTEM", "CurrentControlSet", "Services", "dmwappushservice"), "Start", "dword", (4,), "the WAP Push Message Routing service may start", ""),
    ("delivery_opt", "Delivery Optimization download mode", "HKLM", P("SOFTWARE", "Policies", "Microsoft", "Windows", "DeliveryOptimization"), "DODownloadMode", "dword", (0, 1), "Delivery Optimization download mode is not HTTP/LAN only", "0 = HTTP only, 1 = LAN, 100 = bypass DO; other values can impair Delivery Optimization"),
)


def _read(hive, path, name):
    root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        with winreg.OpenKey(root, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _want(good):
    parts = [g.capitalize() if isinstance(g, str) else str(g) for g in good]
    return parts[0] if len(parts) == 1 else " or ".join(parts)


def run(cfg, state, sources) -> list[Finding]:
    if winreg is None:
        return [Finding("privacy_tweaks", "skipped", "winreg unavailable (not Windows)")]

    hardened = 0
    misses = []
    for (ident, label, hive, path, name, kind, good, what, cost) in CATALOG:
        cur = _read(hive, path, name)
        if cur is None:
            misses.append((label, what, None, good, cost))
            continue
        val = str(cur).strip().lower() if kind == "sz" else cur
        if val in good:
            hardened += 1
        else:
            misses.append((label, what, str(cur), good, cost))

    total = len(CATALOG)
    if misses:
        head = Finding("privacy_tweaks", "amber", str(hardened) + "/" + str(total) + " privacy settings hardened, " + str(len(misses)) + " open")
    else:
        head = Finding("privacy_tweaks", "green", str(hardened) + "/" + str(total) + " privacy settings hardened")

    out = [head]
    for (label, what, cur, good, cost) in misses[:15]:
        msg = label + ("" if cur is not None else " (not set)") + ": " + what + " - hardened = " + _want(good)
        if cost:
            msg = msg + " [if hardened: " + cost + "]"
        out.append(Finding("privacy_tweaks", "amber", msg))
    if len(misses) > 15:
        out.append(Finding("privacy_tweaks", "amber", "and " + str(len(misses) - 15) + " more"))
    return out
