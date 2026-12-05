### Removed

- **`make docker-prune-itest`, `ITEST_PRUNE_AGE` and every `docker image prune` in CI (#554).**
  A prune on a shared runner host deleted images other jobs on the same daemon
  still needed. Builds and CI jobs now remove only the images they created, by
  name; remove a kept `ITEST_ID` image yourself with `docker image rm`.
