# Offline endpoints stay on the Endpoints page

## Problem

An endpoint was known only by its stored events. A server that stopped sending vanished from the Endpoints page when
retention (3 days by default) moved its last events into the archive.

## What changed

- A new table, `endpoint_history`, keeps each endpoint's host, sources and first and last arrival. Retention fills it
  before it deletes events.
- An endpoint with nothing left in the database shows as **offline**. So does one that sent nothing for 24 hours and
  has only old alert or learning evidence left, which would otherwise read as a new, reporting source.
- Its page still opens; learning, exceptions and the bell and globe buttons keep working.
- It returns to **reporting** when it sends again. **Remove endpoint** deletes its history too.
- On the first retention run after the upgrade, endpoints that had already disappeared are recovered from the warm and
  cold archive files. An endpoint removed by an admin is not brought back.

## Limits

- Endpoints whose archives were already deleted cannot be recovered.
- A recovered endpoint lists only the sources that name its host, not logs without a host (such as an nginx access log).
- Restart Watchpost to load the change.
