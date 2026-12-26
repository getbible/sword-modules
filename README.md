# GetBible's private backup of the CrossWire Project

CrossWire is a single point of failure for GetBible. This engine keeps a private backup of SWORD and its modules in case CrossWire goes offline. GetBible does not use this backup in normal operation.

Every collection shares one package name per module. Pin the upstream version and filename, for example `nldow/1.0/NldOW.zip`. A verified correction can change the bytes at that URL. The backup keeps the existing ZIP when only its packaging changes.

See [Module selection and recovery](docs/module-backups.md) for source precedence, catalog fields, replacement safety and local tests.

The [December 2026 repack retirement](maintenance/README.md) documents the one-time cleanup, verification and private recovery procedure.
