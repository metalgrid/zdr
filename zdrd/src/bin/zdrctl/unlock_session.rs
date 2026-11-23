use futures_lite::StreamExt;
use std::error::Error;
use std::future::Future;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::time::Duration;
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, MatchRule, MessageStream, Proxy};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const ROOT: &str = "/org/freedesktop/login1";
const SESSION: &str = "org.freedesktop.login1.Session";
const AUTH: &str = "org.zdr.Authenticator";

pub(super) fn run(args: &[String]) -> std::result::Result<(), String> {
    if !args.is_empty() {
        return Err("usage: zdrctl unlock-session".into());
    }
    let uid = super::effective_uid()
        .filter(|&u| u != 0)
        .ok_or("run unlock-session as the session user, without sudo")?;
    let id = std::env::var("XDG_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("XDG_SESSION_ID is missing")?;
    // An abstract socket needs no file cleanup, even if the process dies.
    let addr = SocketAddr::from_abstract_name(format!("zdr-unlock-session-{uid}"))
        .map_err(|e| e.to_string())?;
    let _lock = UnixListener::bind_addr(&addr)
        .map_err(|e| format!("cannot start a single unlock attempt: {e}"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(25), attempt(uid, &id))
                .await
                .map_err(|_| "unlock attempt timed out".to_string())?
                .map_err(|e| e.to_string())
        })
}

async fn property<T>(proxy: &Proxy<'_>, key: &str) -> Result<T>
where
    T: TryFrom<zbus::zvariant::OwnedValue>,
    T::Error: Into<zbus::Error>,
{
    // Read logind directly. Do not rely on the proxy's property cache.
    let props = Proxy::new(
        proxy.connection(),
        proxy.destination(),
        proxy.path(),
        "org.freedesktop.DBus.Properties",
    )
    .await?;
    let value: zbus::zvariant::OwnedValue = props
        .call("Get", &(proxy.interface().as_str(), key))
        .await?;
    Ok(T::try_from(value).map_err(Into::into)?)
}

async fn check(manager: &Proxy<'_>, session: &Proxy<'_>, uid: u32, id: &str) -> Result<()> {
    let (owner, _): (u32, OwnedObjectPath) = property(session, "User").await?;
    if owner != uid
        || property::<String>(session, "Id").await? != id
        || !property::<bool>(session, "Active").await?
        || !property::<bool>(session, "LockedHint").await?
        || property::<bool>(manager, "PreparingForSleep").await?
    {
        return Err(
            "session is not yours, active and locked, or the system is preparing for sleep".into(),
        );
    }
    Ok(())
}

async fn matched_before_change(
    verify: impl Future<Output = Result<bool>>,
    change: impl Future<Output = ()>,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = change => Err("session changed during face verification".into()),
        result = verify => if result? { Ok(()) } else { Err("face did not match".into()) },
    }
}

async fn attempt(uid: u32, id: &str) -> Result<()> {
    let bus = Connection::system().await?;
    // Keep all checks and the unlock request on the same logind instance.
    let owner = zbus::fdo::DBusProxy::new(&bus)
        .await?
        .get_name_owner(LOGIN.try_into()?)
        .await?;
    let manager = Proxy::new(&bus, &owner, ROOT, MANAGER).await?;
    let path: OwnedObjectPath = manager.call("GetSession", &(id,)).await?;
    let session = Proxy::new(&bus, &owner, &path, SESSION).await?;
    let signals = || {
        MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(&owner)
    };
    // Subscribe first: checking only before and after would miss an unlock and relock.
    let mut session_events =
        MessageStream::for_match_rule(signals()?.path(&path)?.build(), &bus, None).await?;
    let mut sleep_events = MessageStream::for_match_rule(
        signals()?
            .path(ROOT)?
            .interface(MANAGER)?
            .member("PrepareForSleep")?
            .build(),
        &bus,
        None,
    )
    .await?;
    let changed = async {
        tokio::select! { _ = session_events.next() => (), _ = sleep_events.next() => () }
    };
    matched_before_change(
        async {
            check(&manager, &session, uid, id).await?;
            let auth = Proxy::new(&bus, AUTH, "/org/zdr/Authenticator", AUTH).await?;
            let reply = auth.call_method("VerifySelf", &()).await?;
            // Borrow the image buffers. The locker needs only the daemon's decision.
            let body = reply.body();
            let (matched, _, _, _, _): (bool, &str, f64, &[u8], &[u8]) = body.deserialize()?;
            if matched {
                check(&manager, &session, uid, id).await?;
            }
            Ok(matched)
        },
        changed,
    )
    .await?;
    session.call::<_, _, ()>("Unlock", &()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[tokio::test]
    async fn only_a_fresh_match_permits_unlock() {
        assert!(matched_before_change(ready(Ok(true)), pending())
            .await
            .is_ok());
        assert!(matched_before_change(ready(Ok(false)), pending())
            .await
            .is_err());
        assert!(
            matched_before_change(ready(Err("camera failed".into())), pending())
                .await
                .is_err()
        );
        assert!(matched_before_change(ready(Ok(true)), ready(()))
            .await
            .is_err());
        assert!(matched_before_change(pending(), ready(())).await.is_err());
    }
}
