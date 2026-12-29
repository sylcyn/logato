# Logato

Logato is an encrypted, tamper-evident audit log for Rust applications. It records who did what and
when. It does not replace an ordinary debug log.

This file is for agents. The first part is about helping a developer use Logato in their application.
The last part is about changing Logato itself. The [README](README.md) explains every feature, so read
the section you need instead of guessing an API.

## Help the developer learn

The developer should be able to explain and maintain their log without you.

1. Start with what they want to know later, such as "who deleted this invoice?". That decides what to
   record.
2. Read how their application starts, handles errors and stores secrets before you suggest anything.
3. Make the smallest change that works: one log, one real event and one test. Then add the rest.
4. Say why, in a sentence or two, when you first use an idea: why the keys are kept apart, why the
   anchor matters, why an error is not ignored.
5. Show them how to see it work. Search for the event, run `verify`, and tell them what a failure would
   mean.
6. Name what is left for them to do, such as saving the keys.

## Decisions that belong to the developer

Explain the choice, recommend one and ask. Do not decide these silently:

| Decision | What to tell them |
| --- | --- |
| Where the keys live | A secret store, never beside the log. Without the keys the log is lost. See [Keep the keys](README.md#keep-the-keys). |
| Where the anchor lives | Away from the database. Without it, removing the newest entries goes unnoticed. See [Notice missing entries](README.md#notice-missing-entries). |
| What happens if an entry cannot be written | Stop the action or carry on without a record. It depends on how much the record matters. |
| How long to keep entries | Archives past the limit are deleted for good. Their legal or company rules may set it. See [Archive old entries](README.md#archive-old-entries). |
| What personal data to record | Entries cannot be edited later. An ID is usually enough. |

## Pick the right part

| To | Use |
| --- | --- |
| Keep a log in one file | `Logato`. Start here. |
| Add the same details to several events | [`scope` or `with_default_attr`](README.md#add-details-to-several-events) |
| Follow one job from start to end | [`start_trace`](README.md#trace-a-job) |
| Read the log while developing | [`with_plaintext_file`](README.md#read-the-log-while-you-develop) |
| Let users change settings in a file | [`Settings`](README.md#read-settings-from-a-file) |
| Keep entries in PostgreSQL, for a program on several servers | [`PostgresAuditSink`](README.md#postgresql) |
| Write to other places, or let several people sign | [`AuditLogger`](README.md#the-full-logger) |

## Write good events

- Name what happened, as `thing.action`: `invoice.deleted`, `login.failed`. Searches use the start of
  the name.
- Keep names fixed. Put what varies in a target or attribute, not in the name.
- Record failures and refusals too, not only successes.
- Say who acted with `with_actor_user`, or with a scope for a whole request.

```rust
log.record(
    &AuditEvent::notice("invoice.deleted")
        .with_actor_user(user)
        .with_target("invoice", "42")
        .with_attr("reason", "duplicate"),
)?;
```

## Rules to keep

- Never put keys in source code, a settings file, the log or your reply.
- Never record passwords, tokens or other secrets, even though the log is encrypted.
- Never ignore an error from the log, for example with `let _ =`. It means an entry may be missing.
- Never turn off encryption or skip `verify` to make a problem go away. If `verify` fails, leave the
  file as it is and tell the developer.
- Use `with_plaintext_file` only behind `cfg!(debug_assertions)`, unless the developer asks for more.
- Open each log once and share it. See [Share one log across the program](README.md#share-one-log-across-the-program).
- End every trace with `finish` or `fail`.
- Do not claim more than Logato does. It shows changes to a log, but cannot prevent them. Someone with
  the keys can write a false entry.

## Test it

Test the application's own code against a log in memory. This one checks that a failed sign-in leaves a
record:

```rust
#[test]
fn a_failed_login_is_recorded() -> Result<(), LogatoError> {
    let log = Logato::in_memory("my-app", Keys::generate()?)?;
    sign_in(&log, "sam", "wrong password")?;

    let found = log.query().where_action_prefix("login.failed").to_vec()?;
    assert_eq!(found.len(), 1);
    log.verify()?;
    Ok(())
}
```

## Change Logato itself

- Do not change how entries are stored, hashed or signed without asking the maintainer. Existing logs
  would stop opening.
- Add a test that fails without your change. Update the README if users will notice it.
- Start commit messages with a prefix such as `feat:`, `fix:` or `docs:`. Add `!` for a breaking change.
- Run these before a push:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --no-default-features
```

If you change the encoding, hashing or checking of entries, also run the [proofs](README.md#proofs).
If you change `src/postgres_sink.rs` or a trait in `src/sinks.rs`, start a PostgreSQL server that holds
nothing important, name it in `LOGATO_TEST_POSTGRES`, and run:

```sh
cargo test --locked --features postgres --test postgres -- --ignored
```
