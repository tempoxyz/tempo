//! `ZoneIssuerActions` — Zone L2 predeploy (0x1c00...0006): the payouts zone holders have not claimed
//! yet and the assets their issuers cancelled (TIP-1126).

pub use IZoneIssuerActions::{
    IZoneIssuerActionsErrors as ZoneIssuerActionsError,
    IZoneIssuerActionsEvents as ZoneIssuerActionsEvent,
};

crate::sol! {
    /// Applies the issuer actions queued on the Zone's portal and pays holders on request.
    ///
    /// The predeploy holds every payout it owes: a distribution mints what it keeps to this address
    /// once, and a claim is a transfer from there. Active from T17.
    #[sol(abi)]
    #[derive(Debug, PartialEq, Eq)]
    interface IZoneIssuerActions {
        /// Emitted for every distribution the zone processes. `id` is its deposit number on the
        /// portal. `supplyAtRecord` is zero when the zone could not apply it and `refund` is then
        /// the whole funding.
        event DistributionApplied(uint256 indexed id, address indexed asset, address indexed payoutToken, uint256 rate, uint256 supplyAtRecord, uint256 refund);
        /// Emitted for each token a claim pays. `payoutToken` is the token really paid.
        event DistributionClaimed(address indexed account, address indexed asset, address indexed payoutToken, uint256 amount);
        /// Emitted for every forced withdrawal the zone processes. `debited` is what `account` lost.
        event ForcedWithdrawalApplied(address indexed account, address indexed asset, uint256 indexed id, uint256 debited);

        /// The asset was cancelled in this zone.
        error AssetCancelled();
        /// The caller may not read `account`.
        error Unauthorized();

        /// Pays the caller everything it is owed for holding `asset`.
        function claimDistributions(address asset) external;
        /// What a claim would pay `account` in `payoutToken` now. Readable by `account` and by the
        /// readers of its organisation.
        function pendingDistribution(address asset, address payoutToken, address account) external view returns (uint256);
        /// The distinct tokens a claim for `asset` pays now, oldest first. If a payout token was
        /// cancelled, that is the token its own holders were paid in.
        function payoutTokens(address asset) external view returns (address[] memory);
        function isAssetCancelled(address asset) external view returns (bool);
    }
}
