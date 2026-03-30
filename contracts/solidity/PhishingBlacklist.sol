// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title PhishingBlacklist
 * @dev Immutable blockchain-based phishing URL registry
 * Stores verified phishing URLs with metadata and reputation system
 */
contract PhishingBlacklist {
    
    // ============ Structs ============
    
    struct PhishingReport {
        string url;
        string domain;
        bytes32 urlHash;           // SHA256 hash of URL for verification
        uint256 timestamp;
        address reporter;
        uint8 severity;            // 1-10 scale
        string category;           // "phishing", "malware", "scam", etc.
        uint256 verificationCount; // Number of verifiers
        bool isActive;             // Can be deactivated if false positive
        string evidence;           // IPFS hash or description
    }
    
    struct ReporterReputation {
        uint256 totalReports;
        uint256 verifiedReports;
        uint256 reputationScore;   // 0-100
        bool isTrusted;
        uint256 joinDate;
    }
    
    // ============ State Variables ============
    
    address public owner;
    address[] public validators;
    mapping(address => bool) public isValidator;
    
    // URL storage: hash => report
    mapping(bytes32 => PhishingReport) public blacklist;
    bytes32[] public allHashes;
    
    // Domain-based lookup
    mapping(string => bytes32[]) public domainToHashes;
    
    // Reporter tracking
    mapping(address => ReporterReputation) public reporters;
    address[] public allReporters;
    
    // Statistics
    uint256 public totalReports;
    uint256 public activeBlacklistCount;
    
    // Consensus threshold
    uint256 public constant VERIFICATION_THRESHOLD = 3;
    uint256 public constant MIN_REPUTATION_TO_REPORT = 10;
    
    // ============ Events ============
    
    event URLReported(
        bytes32 indexed urlHash,
        string url,
        string domain,
        address indexed reporter,
        uint8 severity,
        uint256 timestamp
    );
    
    event URLVerified(
        bytes32 indexed urlHash,
        address indexed verifier,
        uint256 verificationCount
    );
    
    event URLRemoved(
        bytes32 indexed urlHash,
        address indexed removedBy,
        string reason
    );
    
    event ReporterRegistered(
        address indexed reporter,
        uint256 timestamp
    );
    
    event ReputationUpdated(
        address indexed reporter,
        uint256 newScore,
        uint256 totalVerified
    );
    
    event ValidatorAdded(address indexed validator, address indexed addedBy);
    event ValidatorRemoved(address indexed validator, address indexed removedBy);
    
    // ============ Modifiers ============
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner allowed");
        _;
    }
    
    modifier onlyValidator() {
        require(isValidator[msg.sender], "Only validators allowed");
        _;
    }
    
    modifier onlyTrustedReporter() {
        require(
            reporters[msg.sender].reputationScore >= MIN_REPUTATION_TO_REPORT ||
            reporters[msg.sender].totalReports == 0,
            "Insufficient reputation"
        );
        _;
    }
    
    // ============ Constructor ============
    
    constructor() {
        owner = msg.sender;
        isValidator[msg.sender] = true;
        validators.push(msg.sender);
    }
    
    // ============ Core Functions ============
    
    /**
     * @dev Report a new phishing URL
     */
    function reportPhishingURL(
        string memory _url,
        string memory _domain,
        uint8 _severity,
        string memory _category,
        string memory _evidence
    ) public onlyTrustedReporter returns (bytes32) {
        require(_severity >= 1 && _severity <= 10, "Severity must be 1-10");
        require(bytes(_url).length > 0, "URL cannot be empty");
        require(bytes(_url).length <= 2048, "URL too long");
        
        bytes32 urlHash = keccak256(abi.encodePacked(_url));
        
        require(!blacklist[urlHash].isActive, "URL already reported and active");
        
        // Create report
        PhishingReport memory report = PhishingReport({
            url: _url,
            domain: _domain,
            urlHash: urlHash,
            timestamp: block.timestamp,
            reporter: msg.sender,
            severity: _severity,
            category: _category,
            verificationCount: 1,  // Reporter counts as first verification
            isActive: true,
            evidence: _evidence
        });
        
        // Store report
        blacklist[urlHash] = report;
        allHashes.push(urlHash);
        domainToHashes[_domain].push(urlHash);
        
        // Update reporter stats
        if (reporters[msg.sender].joinDate == 0) {
            reporters[msg.sender].joinDate = block.timestamp;
            allReporters.push(msg.sender);
            emit ReporterRegistered(msg.sender, block.timestamp);
        }
        
        reporters[msg.sender].totalReports++;
        
        // Update reputation
        _updateReputation(msg.sender);
        
        totalReports++;
        activeBlacklistCount++;
        
        emit URLReported(urlHash, _url, _domain, msg.sender, _severity, block.timestamp);
        
        return urlHash;
    }
    
    /**
     * @dev Verify an existing phishing report (validator only)
     */
    function verifyReport(bytes32 _urlHash) public onlyValidator {
        require(blacklist[_urlHash].isActive, "Report not active");
        require(blacklist[_urlHash].timestamp > 0, "Report does not exist");
        
        blacklist[_urlHash].verificationCount++;
        
        // Update reporter reputation
        address reporter = blacklist[_urlHash].reporter;
        reporters[reporter].verifiedReports++;
        _updateReputation(reporter);
        
        emit URLVerified(_urlHash, msg.sender, blacklist[_urlHash].verificationCount);
    }
    
    /**
     * @dev Batch verify multiple reports
     */
    function batchVerify(bytes32[] memory _urlHashes) public onlyValidator {
        for (uint i = 0; i < _urlHashes.length; i++) {
            if (blacklist[_urlHashes[i]].isActive && blacklist[_urlHashes[i]].timestamp > 0) {
                verifyReport(_urlHashes[i]);
            }
        }
    }
    
    /**
     * @dev Check if URL is blacklisted
     */
    function isBlacklisted(string memory _url) public view returns (bool, uint8) {
        bytes32 urlHash = keccak256(abi.encodePacked(_url));
        PhishingReport memory report = blacklist[urlHash];
        
        if (!report.isActive) return (false, 0);
        
        // Must have minimum verifications
        if (report.verificationCount < VERIFICATION_THRESHOLD) {
            return (false, 0);
        }
        
        return (true, report.severity);
    }
    
    /**
     * @dev Batch check multiple URLs
     */
    function batchCheck(string[] memory _urls) 
        public 
        view 
        returns (bool[] memory blacklisted, uint8[] memory severities) 
    {
        blacklisted = new bool[](_urls.length);
        severities = new uint8[](_urls.length);
        
        for (uint i = 0; i < _urls.length; i++) {
            (blacklisted[i], severities[i]) = isBlacklisted(_urls[i]);
        }
        
        return (blacklisted, severities);
    }
    
    /**
     * @dev Get full report details
     */
    function getReport(bytes32 _urlHash) 
        public 
        view 
        returns (PhishingReport memory) 
    {
        require(blacklist[_urlHash].timestamp > 0, "Report does not exist");
        return blacklist[_urlHash];
    }
    
    /**
     * @dev Get all hashes for a domain
     */
    function getDomainReports(string memory _domain) 
        public 
        view 
        returns (bytes32[] memory) 
    {
        return domainToHashes[_domain];
    }
    
    /**
     * @dev Remove false positive (requires validator consensus)
     */
    function removeFalsePositive(bytes32 _urlHash, string memory _reason) 
        public 
        onlyValidator 
    {
        require(blacklist[_urlHash].isActive, "Already inactive");
        require(
            blacklist[_urlHash].verificationCount < VERIFICATION_THRESHOLD * 2,
            "Too many verifications to remove easily"
        );
        
        blacklist[_urlHash].isActive = false;
        activeBlacklistCount--;
        
        emit URLRemoved(_urlHash, msg.sender, _reason);
    }
    
    /**
     * @dev Reactivate a removed report (owner only)
     */
    function reactivateReport(bytes32 _urlHash) public onlyOwner {
        require(!blacklist[_urlHash].isActive, "Already active");
        require(blacklist[_urlHash].timestamp > 0, "Report does not exist");
        
        blacklist[_urlHash].isActive = true;
        activeBlacklistCount++;
    }
    
    // ============ Internal Functions ============
    
    function _updateReputation(address _reporter) internal {
        ReporterReputation storage rep = reporters[_reporter];
        
        if (rep.totalReports == 0) {
            rep.reputationScore = 50; // Starting reputation
        } else {
            // Calculate accuracy-based reputation
            uint256 accuracy = (rep.verifiedReports * 100) / rep.totalReports;
            rep.reputationScore = accuracy;
        }
        
        rep.isTrusted = rep.reputationScore >= 80;
        
        emit ReputationUpdated(_reporter, rep.reputationScore, rep.verifiedReports);
    }
    
    // ============ Admin Functions ============
    
    function addValidator(address _validator) public onlyOwner {
        require(!isValidator[_validator], "Already validator");
        require(_validator != address(0), "Invalid address");
        
        isValidator[_validator] = true;
        validators.push(_validator);
        
        emit ValidatorAdded(_validator, msg.sender);
    }
    
    function removeValidator(address _validator) public onlyOwner {
        require(isValidator[_validator], "Not a validator");
        require(_validator != owner, "Cannot remove owner");
        require(validators.length > 1, "Cannot remove last validator");
        
        isValidator[_validator] = false;
        
        // Remove from array
        for (uint i = 0; i < validators.length; i++) {
            if (validators[i] == _validator) {
                validators[i] = validators[validators.length - 1];
                validators.pop();
                break;
            }
        }
        
        emit ValidatorRemoved(_validator, msg.sender);
    }
    
    function transferOwnership(address _newOwner) public onlyOwner {
        require(_newOwner != address(0), "Invalid address");
        owner = _newOwner;
    }
    
    // ============ View Functions ============
    
    function getAllActiveHashes(uint256 _start, uint256 _limit) 
        public 
        view 
        returns (bytes32[] memory) 
    {
        uint256 end = _start + _limit;
        if (end > allHashes.length) end = allHashes.length;
        if (_start >= end) return new bytes32[](0);
        
        bytes32[] memory result = new bytes32[](end - _start);
        uint256 count = 0;
        
        for (uint256 i = _start; i < end; i++) {
            if (blacklist[allHashes[i]].isActive) {
                result[count] = allHashes[i];
                count++;
            }
        }
        
        // Trim array to actual size
        assembly {
            mstore(result, count)
        }
        
        return result;
    }
    
    function getRecentReports(uint256 _count) 
        public 
        view 
        returns (bytes32[] memory) 
    {
        uint256 start = allHashes.length > _count ? allHashes.length - _count : 0;
        uint256 resultLength = allHashes.length - start;
        bytes32[] memory result = new bytes32[](resultLength);
        
        for (uint256 i = 0; i < resultLength; i++) {
            result[i] = allHashes[start + i];
        }
        
        return result;
    }
    
    function getReporterStats(address _reporter) 
        public 
        view 
        returns (ReporterReputation memory) 
    {
        return reporters[_reporter];
    }
    
    function getValidatorCount() public view returns (uint256) {
        return validators.length;
    }
    
    function getAllValidators() public view returns (address[] memory) {
        return validators;
    }
    
    function getContractStats() 
        public 
        view 
        returns (
            uint256 _totalReports,
            uint256 _activeCount,
            uint256 _validatorCount,
            uint256 _reporterCount
        ) 
    {
        return (totalReports, activeBlacklistCount, validators.length, allReporters.length);
    }
    
    // ============ Emergency Functions ============
    
    /**
     * @dev Emergency pause - disable all new reports
     */
    bool public paused = false;
    
    modifier whenNotPaused() {
        require(!paused, "Contract is paused");
        _;
    }
    
    function pause() public onlyOwner {
        paused = true;
    }
    
    function unpause() public onlyOwner {
        paused = false;
    }
    
    // Override report function with pause check
    function reportPhishingURL(
        string memory _url,
        string memory _domain,
        uint8 _severity,
        string memory _category,
        string memory _evidence
    ) public whenNotPaused onlyTrustedReporter returns (bytes32) {
        // Call original logic via internal function
        return _reportPhishingURLInternal(_url, _domain, _severity, _category, _evidence);
    }
    
    function _reportPhishingURLInternal(
        string memory _url,
        string memory _domain,
        uint8 _severity,
        string memory _category,
        string memory _evidence
    ) internal returns (bytes32) {
        // Original implementation copied here for internal use
        require(_severity >= 1 && _severity <= 10, "Severity must be 1-10");
        require(bytes(_url).length > 0, "URL cannot be empty");
        require(bytes(_url).length <= 2048, "URL too long");
        
        bytes32 urlHash = keccak256(abi.encodePacked(_url));
        
        require(!blacklist[urlHash].isActive, "URL already reported and active");
        
        PhishingReport memory report = PhishingReport({
            url: _url,
            domain: _domain,
            urlHash: urlHash,
            timestamp: block.timestamp,
            reporter: msg.sender,
            severity: _severity,
            category: _category,
            verificationCount: 1,
            isActive: true,
            evidence: _evidence
        });
        
        blacklist[urlHash] = report;
        allHashes.push(urlHash);
        domainToHashes[_domain].push(urlHash);
        
        if (reporters[msg.sender].joinDate == 0) {
            reporters[msg.sender].joinDate = block.timestamp;
            allReporters.push(msg.sender);
            emit ReporterRegistered(msg.sender, block.timestamp);
        }
        
        reporters[msg.sender].totalReports++;
        _updateReputation(msg.sender);
        
        totalReports++;
        activeBlacklistCount++;
        
        emit URLReported(urlHash, _url, _domain, msg.sender, _severity, block.timestamp);
        
        return urlHash;
    }
}