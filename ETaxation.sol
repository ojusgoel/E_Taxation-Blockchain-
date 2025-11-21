// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/*
  ETaxation.sol
  Robust starter contract implementing:
  - Role & permission management
  - Taxpayer registration + KYC (IPFS CID)
  - Return submission (IPFS CID)
  - Assessment by authority
  - Oracle conversion (fiat -> token)
  - Payment (ERC20 stable or native ETH)
  - Penalty & interest calculation
  - Dispute & appeal
  - Audit trail & logging
  - Refund processing
  - Tax calculation via configurable slabs

  Important: This is a foundation for development and testing only.
  Do not deploy to mainnet without audits, legal review, and off-chain integrations.
*/

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface IERC20Decimals {
    function decimals() external view returns (uint8);
}

contract ETaxation is AccessControl, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // Roles
    bytes32 public constant ADMIN_ROLE = DEFAULT_ADMIN_ROLE;
    bytes32 public constant TAX_AUTHORITY_ROLE = keccak256("TAX_AUTHORITY_ROLE");
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    // Payment token (if address(0) then native ETH payments allowed)
    IERC20 public stableToken;
    bool public nativePaymentEnabled;

    // Oracle: price of 1 fiat unit expressed in token smallest units with 18 decimals precision
    // Example: if 1 fiat = 0.5 USDC and USDC has 6 decimals, we store priceScaled = 0.5 * 1e18 = 5e17
    // convertFiatToToken will appropriately scale with token decimals.
    uint256 public priceScaled; // 1 fiat == priceScaled (1e18 scale)
    address public priceUpdater; // who can update the price (admin typically)

    // Penalty config
    uint256 public penaltyRatePerDayBps = 50; // 0.5% per day = 50 basis points
    uint256 public penaltyGracePeriodDays = 7;

    // Tax slab model (simple): arrays of upper bounds and rates (bps)
    // slabsUpper[i] is upper bound fiat amount (inclusive) for slab i; last slabUpper = 0 means "no upper bound"
    uint256[] public slabsUpper; // in fiat units (e.g., rupees)
    uint256[] public slabsRateBps; // rate in basis points (1% = 100 bps)

    enum ReturnStatus { None, Submitted, Assessed, Paid, Disputed, Audited, Rejected, Refunded }

    struct Taxpayer {
        bool exists;
        string kycCID;     // IPFS CID or off-chain pointer to KYC docs
        bool kycVerified;  // flagged by authority
        uint256 registeredAt;
    }

    struct TaxReturn {
        uint256 id;
        address taxpayer;
        string period;         // e.g., "2025-01-01_to_2025-12-31"
        uint256 declaredIncome; // fiat smallest units (you choose units consistently)
        uint256 taxDue;         // fiat units (before conversion)
        string docsCID;         // IPFS CID for return docs
        ReturnStatus status;
        uint256 submittedAt;
        uint256 assessedAt;
        uint256 paidAt;
        uint256 dueDate;        // timestamp by which payment should be completed
        string auditorNoteCID;  // optional
    }

    // Storage
    uint256 private nextReturnId = 1;
    mapping(address => Taxpayer) public taxpayers;
    mapping(uint256 => TaxReturn) public taxReturns;
    mapping(address => uint256[]) public returnsByTaxpayer;
    mapping(uint256 => string[]) public disputeCIDs; // multiple dispute documents possible
    mapping(uint256 => string[]) public auditCIDs;   // audit docs

    // Events - useful for off-chain indexing and audit trail
    event TaxpayerRegistered(address indexed who, string kycCID);
    event KYCVerified(address indexed who, bool verified, address indexed verifier, string noteCID);
    event ReturnSubmitted(uint256 indexed returnId, address indexed taxpayer, string period, string docsCID);
    event ReturnAssessed(uint256 indexed returnId, uint256 taxDue, address indexed assessor);
    event PriceUpdated(uint256 newPriceScaled, address indexed updater);
    event PaymentReceived(uint256 indexed returnId, address indexed payer, uint256 tokenAmount, bool native);
    event PenaltyApplied(uint256 indexed returnId, uint256 penaltyFiat);
    event ReturnDisputed(uint256 indexed returnId, address indexed taxpayer, string reasonCID);
    event ReturnAudited(uint256 indexed returnId, address indexed auditor, string auditCID);
    event RefundProcessed(uint256 indexed returnId, address indexed to, uint256 amountToken);
    event ReturnRejected(uint256 indexed returnId, address indexed by, string reasonCID);

    // Errors (custom revert reasons)
    error NotRegistered();
    error NotKYCVerified();
    error InvalidReturn();
    error Unauthorized();
    error AlreadyExists();
    error InvalidPaymentAmount();
    error OracleNotSet();
    error TokenTransferFailed();

    // Modifiers
    modifier onlyAdmin() {
        if (!hasRole(ADMIN_ROLE, msg.sender)) revert Unauthorized();
        _;
    }
    modifier onlyAuthority() {
        if (!hasRole(TAX_AUTHORITY_ROLE, msg.sender)) revert Unauthorized();
        _;
    }
    modifier onlyAuditor() {
        if (!hasRole(AUDITOR_ROLE, msg.sender)) revert Unauthorized();
        _;
    }

    constructor(address _stableToken, address _priceUpdater) {
        _grantRole(ADMIN_ROLE, msg.sender);
        _grantRole(TAX_AUTHORITY_ROLE, msg.sender);
        _grantRole(AUDITOR_ROLE, msg.sender);
        _grantRole(PAUSER_ROLE, msg.sender);

        stableToken = IERC20(_stableToken);
        nativePaymentEnabled = (_stableToken == address(0));
        priceUpdater = _priceUpdater;
        // initialize simple slabs (example)
        // 0 - 250,000 -> 0%
        // 250,000 - 500,000 -> 5%
        // 500,000 - 1,000,000 -> 20%
        // 1,000,000+ -> 30% (last slabUpper = 0 indicates unlimited)
        slabsUpper = [uint256(250000), 500000, 1000000, 0];
        slabsRateBps = [uint256(0), 500, 2000, 3000]; // 0, 5%, 20%, 30%
    }

    // -------------------------
    // Administration functions
    // -------------------------
    function setStableToken(address _token) external onlyAdmin {
        stableToken = IERC20(_token);
        nativePaymentEnabled = (_token == address(0));
    }

    function setPriceUpdater(address _updater) external onlyAdmin {
        priceUpdater = _updater;
    }

    function setPriceScaled(uint256 _priceScaled) external {
        if (msg.sender != priceUpdater && !hasRole(ADMIN_ROLE, msg.sender)) revert Unauthorized();
        priceScaled = _priceScaled;
        emit PriceUpdated(_priceScaled, msg.sender);
    }

    function setPenaltyConfig(uint256 _bpsPerDay, uint256 _graceDays) external onlyAdmin {
        penaltyRatePerDayBps = _bpsPerDay;
        penaltyGracePeriodDays = _graceDays;
    }

    function setTaxSlabs(uint256[] calldata _slabsUpper, uint256[] calldata _ratesBps) external onlyAdmin {
        require(_slabsUpper.length == _ratesBps.length, "length mismatch");
        slabsUpper = _slabsUpper;
        slabsRateBps = _ratesBps;
    }

    // -------------------------
    // Taxpayer management (Module 1 & 9)
    // -------------------------
    function registerTaxpayer(address who, string calldata kycCID) external onlyAdmin {
        if (taxpayers[who].exists) revert AlreadyExists();
        taxpayers[who] = Taxpayer({
            exists: true,
            kycCID: kycCID,
            kycVerified: false,
            registeredAt: block.timestamp
        });
        emit TaxpayerRegistered(who, kycCID);
    }

    function verifyKYC(address who, bool ok, string calldata noteCID) external onlyAuthority {
        if (!taxpayers[who].exists) revert NotRegistered();
        taxpayers[who].kycVerified = ok;
        emit KYCVerified(who, ok, msg.sender, noteCID);
    }

    // -------------------------
    // Return submission (Module 2)
    // -------------------------
    function submitReturn(
        string calldata period,
        uint256 declaredIncome,
        string calldata docsCID,
        uint256 dueDateTimestamp
    ) external {
        Taxpayer memory t = taxpayers[msg.sender];
        if (!t.exists) revert NotRegistered();
        if (!t.kycVerified) revert NotKYCVerified();

        uint256 id = nextReturnId++;
        TaxReturn storage tr = taxReturns[id];
        tr.id = id;
        tr.taxpayer = msg.sender;
        tr.period = period;
        tr.declaredIncome = declaredIncome;
        tr.taxDue = 0;
        tr.docsCID = docsCID;
        tr.status = ReturnStatus.Submitted;
        tr.submittedAt = block.timestamp;
        tr.dueDate = dueDateTimestamp;

        returnsByTaxpayer[msg.sender].push(id);

        emit ReturnSubmitted(id, msg.sender, period, docsCID);
    }

    // -------------------------
    // Assessment (Module 3) & Tax Calculation
    // -------------------------
    // Authority assesses and sets taxDue (in fiat units)
    function assessReturn(uint256 returnId, string calldata assessorNoteCID) external onlyAuthority {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        require(tr.status == ReturnStatus.Submitted || tr.status == ReturnStatus.Disputed, "invalid status");

        // Calculate tax using configured slabs from declaredIncome
        uint256 tax = _calculateTaxFiat(tr.declaredIncome);
        tr.taxDue = tax;
        tr.status = ReturnStatus.Assessed;
        tr.assessedAt = block.timestamp;
        emit ReturnAssessed(returnId, tax, msg.sender);

        // optionally store assessor note in auditCIDs (reuse audit storage)
        if (bytes(assessorNoteCID).length > 0) {
            auditCIDs[returnId].push(assessorNoteCID);
        }
    }

    // Pure function implementing slab calculation (fiat units)
    function _calculateTaxFiat(uint256 income) internal view returns (uint256) {
        uint256 remaining = income;
        uint256 totalTax = 0;
        for (uint256 i = 0; i < slabsUpper.length; i++) {
            uint256 upper = slabsUpper[i];
            uint256 rateBps = slabsRateBps[i];
            if (upper == 0) {
                // unlimited slab
                uint256 taxable = remaining;
                totalTax += (taxable * rateBps) / 10000;
                break;
            }
            if (income <= upper) {
                // portion within this slab = remaining
                uint256 slabLower = (i == 0) ? 0 : slabsUpper[i-1];
                uint256 taxable = 0;
                if (income > slabLower) {
                    taxable = income - slabLower;
                }
                totalTax += (taxable * rateBps) / 10000;
                break;
            } else {
                // whole slab taxed
                uint256 slabLower = (i == 0) ? 0 : slabsUpper[i-1];
                uint256 slabSize = upper - slabLower;
                totalTax += (slabSize * rateBps) / 10000;
            }
        }
        return totalTax;
    }

    // Public view wrapper
    function calculateTaxFiat(uint256 income) external view returns (uint256) {
        return _calculateTaxFiat(income);
    }

    // -------------------------
    // Oracle conversion (Module 11)
    // -------------------------
    // Converts fiat units to token smallest units using priceScaled (1 fiat => priceScaled * 1e-18 tokens)
    // token decimals considered for final scaling.
    function convertFiatToTokenAmount(uint256 fiatAmount) public view returns (uint256) {
        if (priceScaled == 0) revert OracleNotSet();
        if (address(stableToken) == address(0)) {
            // native chain native token assumed to have 18 decimals
            // tokenAmount = fiatAmount * priceScaled / 1e18
            return (fiatAmount * priceScaled) / 1e18;
        } else {
            // token decimals may not be 18
            uint8 dec = IERC20Decimals(address(stableToken)).decimals();
            // priceScaled has 1e18 scale => tokenAmount = fiat * priceScaled / 1e18 * (10**dec)
            // combine carefully to avoid overflow
            uint256 tokenAmountTimes1eDec = (fiatAmount * priceScaled) / 1e18;
            return tokenAmountTimes1eDec * (10 ** dec);
        }
    }

    // -------------------------
    // Payment (Module 4) + Penalty (Module 7)
    // -------------------------
    // Pay using ERC20 stable token or native (if enabled).
    // Caller must approve token transfer beforehand for ERC20 path.
    function payReturnWithToken(uint256 returnId, uint256 tokenAmount) external nonReentrant {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        require(tr.status == ReturnStatus.Assessed, "not payable");
        require(msg.sender == tr.taxpayer, "only taxpayer");

        // compute fiat due including penalty (if any)
        uint256 fiatDueWithPenalty = _fiatDueWithPenalty(returnId);

        uint256 requiredTokenAmount = convertFiatToTokenAmount(fiatDueWithPenalty);

        require(tokenAmount >= requiredTokenAmount, "insufficient token amount");

        // transfer tokens from payer to contract
        if (address(stableToken) == address(0)) revert Unauthorized(); // if contract configured for native only, use native function
        stableToken.safeTransferFrom(msg.sender, address(this), tokenAmount);

        tr.status = ReturnStatus.Paid;
        tr.paidAt = block.timestamp;
        emit PaymentReceived(returnId, msg.sender, tokenAmount, false);
    }

    // Native ETH payment function (if nativePaymentEnabled)
    function payReturnWithNative(uint256 returnId) external payable nonReentrant {
        if (!nativePaymentEnabled) revert Unauthorized();
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        require(tr.status == ReturnStatus.Assessed, "not payable");
        require(msg.sender == tr.taxpayer, "only taxpayer");

        uint256 fiatDueWithPenalty = _fiatDueWithPenalty(returnId);
        uint256 requiredNative = convertFiatToTokenAmount(fiatDueWithPenalty); // for native token assumed 18 decimals

        require(msg.value >= requiredNative, "insufficient native amount");

        tr.status = ReturnStatus.Paid;
        tr.paidAt = block.timestamp;
        emit PaymentReceived(returnId, msg.sender, msg.value, true);

        // If sender overpaid, keep remainder for refund process (explicit)
    }

    // compute penalty in fiat units (rounded down)
    function _computePenaltyFiat(uint256 returnId) public view returns (uint256) {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();

        if (tr.dueDate == 0) return 0;
        if (tr.paidAt != 0) {
            if (tr.paidAt <= tr.dueDate) return 0;
            uint256 lateSeconds = tr.paidAt - tr.dueDate;
            uint256 lateDays = lateSeconds / 1 days;
            if (lateDays <= penaltyGracePeriodDays) return 0;
            uint256 chargeDays = lateDays - penaltyGracePeriodDays;
            // penalty = taxDue * penaltyRatePerDayBps * chargeDays / 10000
            return (tr.taxDue * penaltyRatePerDayBps * chargeDays) / 10000;
        } else {
            // not paid yet, compute as of now
            if (block.timestamp <= tr.dueDate) return 0;
            uint256 lateSeconds = block.timestamp - tr.dueDate;
            uint256 lateDays = lateSeconds / 1 days;
            if (lateDays <= penaltyGracePeriodDays) return 0;
            uint256 chargeDays = lateDays - penaltyGracePeriodDays;
            return (tr.taxDue * penaltyRatePerDayBps * chargeDays) / 10000;
        }
    }

    // Returns fiat due including penalty (taxDue + penalty)
    function _fiatDueWithPenalty(uint256 returnId) internal view returns (uint256) {
        TaxReturn storage tr = taxReturns[returnId];
        uint256 penalty = _computePenaltyFiat(returnId);
        return tr.taxDue + penalty;
    }

    // Public view to get fiat due with penalty
    function fiatDueWithPenalty(uint256 returnId) external view returns (uint256) {
        return _fiatDueWithPenalty(returnId);
    }

    // -------------------------
    // Dispute & Appeal (Module 5)
    // -------------------------
    function disputeReturn(uint256 returnId, string calldata reasonCID) external {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        if (msg.sender != tr.taxpayer) revert Unauthorized();
        require(tr.status == ReturnStatus.Assessed || tr.status == ReturnStatus.Rejected, "cannot dispute now");
        tr.status = ReturnStatus.Disputed;
        disputeCIDs[returnId].push(reasonCID);
        emit ReturnDisputed(returnId, msg.sender, reasonCID);
    }

    // Authority resolves dispute by reassessing or accepting
    function resolveDisputeReassess(uint256 returnId, uint256 newTaxDue, string calldata noteCID) external onlyAuthority {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        require(tr.status == ReturnStatus.Disputed, "not disputed");
        tr.taxDue = newTaxDue;
        tr.status = ReturnStatus.Assessed;
        if (bytes(noteCID).length > 0) auditCIDs[returnId].push(noteCID);
        emit ReturnAssessed(returnId, newTaxDue, msg.sender);
    }

    // -------------------------
    // Audit (Module 6)
    // -------------------------
    function auditReturn(uint256 returnId, string calldata auditCID, bool accepted) external onlyAuditor {
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        if (!(tr.status == ReturnStatus.Paid || tr.status == ReturnStatus.Assessed)) revert InvalidReturn();
        if (accepted) {
            tr.status = ReturnStatus.Audited;
            tr.auditorNoteCID = auditCID;
            emit ReturnAudited(returnId, msg.sender, auditCID);
        } else {
            tr.status = ReturnStatus.Rejected;
            auditCIDs[returnId].push(auditCID);
            emit ReturnRejected(returnId, msg.sender, auditCID);
        }
    }

    // -------------------------
    // Refund processing (Module 8)
    // -------------------------
    // Issue refund in token or native
    function processRefundToken(uint256 returnId, address to, uint256 tokenAmount) external onlyAuthority nonReentrant {
        if (address(stableToken) == address(0)) revert Unauthorized();
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        // send token
        stableToken.safeTransfer(to, tokenAmount);
        tr.status = ReturnStatus.Refunded;
        emit RefundProcessed(returnId, to, tokenAmount);
    }

    function processRefundNative(uint256 returnId, address payable to, uint256 amount) external onlyAuthority nonReentrant {
        if (!nativePaymentEnabled) revert Unauthorized();
        TaxReturn storage tr = taxReturns[returnId];
        if (tr.id == 0) revert InvalidReturn();
        (bool sent, ) = to.call{value: amount}("");
        require(sent, "native send failed");
        tr.status = ReturnStatus.Refunded;
        emit RefundProcessed(returnId, to, amount);
    }

    // -------------------------
    // Withdraw collected taxes to treasury (Admin)
    // -------------------------
    function withdrawTokens(address to, uint256 amount) external onlyAdmin nonReentrant {
        if (address(stableToken) == address(0)) revert Unauthorized();
        stableToken.safeTransfer(to, amount);
    }

    function withdrawNative(address payable to, uint256 amount) external onlyAdmin nonReentrant {
        (bool sent, ) = to.call{value: amount}("");
        require(sent, "native withdraw failed");
    }

    // -------------------------
    // Read helpers
    // -------------------------
    function getReturnsOf(address who) external view returns (uint256[] memory) {
        return returnsByTaxpayer[who];
    }

    function getDisputes(uint256 returnId) external view returns (string[] memory) {
        return disputeCIDs[returnId];
    }

    function getAuditDocs(uint256 returnId) external view returns (string[] memory) {
        return auditCIDs[returnId];
    }

    // Fallback to receive native tokens if allowed
    receive() external payable {}
    fallback() external payable {}
}