# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `alpn` option (`Options.ALPN`): extra ALPN protocols the listener offers
  after `http/1.1`. A client that selects one of them is served the same
  HTTP/1.1 API; before, net/http closed such a connection.

## [1.1.0] - 2026-12-16

### Versioning

First public release. Versions 0.x.y were pre-release builds and 1.0.x the
internal stable releases; 1.1.0 is everything collected together for the
open-source release. Tags before 1.1.0 are not published.

### Added

- First public release.
