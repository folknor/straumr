straumr_base::lock_classes! {
    /// The load of roots that is current for a policy.
    Roots: RootsLock under [];
    /// A value that is waited for.
    Later: LaterLock under [Roots];
    /// A limit shared by a group of root policies.
    Group: GroupLock under [Roots];
    /// Who gets a place to run work that blocks.
    Places: PlacesLock under [Roots, Group];
}
