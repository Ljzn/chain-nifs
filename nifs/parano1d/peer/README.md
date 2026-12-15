# Parano1d peer diagnostic

Build with Rust 1.96 after initializing the pinned upstream submodule from the repository root.

    git submodule update --init nifs/parano1d/vendor/parano1d
    cargo +1.96.0 build --locked --manifest-path nifs/parano1d/peer/Cargo.toml

The executable uses the upstream libp2p network profile, bounded header and object codecs. Read commands support these forms.

    parano1d-peer /dns4/mseed1.parano1d.org/tcp/9600
    parano1d-peer PEER_MULTIADDR BANK_DIGEST HEIGHT [ARCHIVE_DIR]
    parano1d-peer replay ARCHIVE_DIR HEIGHT HASH
    parano1d-peer project ARCHIVE_DIR HEIGHT HASH

The first command prints an **untrusted** profile observation. Supply an independently pinned 32-byte hex bank digest for reads. The next command requests up to two contiguous headers and the first body if advertised. With an archive path it requires the body. Replay checks length, checksum, height, block ID and height-selected logical transaction root. Project verifies ordinary receipt inclusion and emits grouped payment records. Contract groups must never be treated as ordinary NOID payments.

These commands do not establish canonical chain membership or verify a recursive HistoryStep proof. The archive is content addressed and may hold forks. A separate, authenticated finalized block ID is required for wallet use.

Add an expected block hash after ARCHIVE_DIR to require that block and return one JSON payment projection. A missing object fails the call.

    parano1d-peer state PEER_MULTIADDR BANK_DIGEST
    parano1d-peer state PEER_MULTIADDR BANK_DIGEST HEIGHT ARCHIVE_DIR HASH [MANIFEST_DIGEST [SLOT ...]]

The first form returns an observed snapshot. With a block pin, the second form checks the descriptor tree against the archived header, obtains output hints from empty segments and checks the header path back to the user epoch anchor. For input reads, use the same manifest digest and up to 64 slots. The client verifies each returned segment root against the descriptor tree and returns the slot owner, value and creation ID. No transfer secret is sent to the peer.

The explicit relay subcommand accepts a single already authorized ordinary intent via a four-byte big-endian size prefix and binary stdin. It submits only after the remote network profile matches. A peer response indicates transport receipt only. Do not use it in read-only checks.
