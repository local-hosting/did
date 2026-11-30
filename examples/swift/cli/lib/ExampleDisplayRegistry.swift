import DID

/// Same wordlists as `examples/js/lib/demo-wordlists.ts`.
public func configureExampleDisplayRegistry() {
  let lists: AliasWordTriplet = (
    ["ripe", "bold", "calm", "keen", "wild", "soft"],
    ["amber", "umber", "jade", "slate", "rose", "moss"],
    ["sparrow", "otter", "finch", "heron", "lynx", "crane"]
  )
  let profile = AliasKindProfile(wordlists: lists, seedIncludesKind: false, dedupSlots: false)
  configureDisplayRegistry(
    createDisplayRegistry(
      profilesByKind: ["user": profile],
      fallback: profile,
      defaultKind: "user"
    )
  )
}