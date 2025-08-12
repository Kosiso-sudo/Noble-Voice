# Anonymous Whistleblower Protection Platform

A decentralized smart contract platform built on Stacks blockchain for secure, anonymous reporting of misconduct with cryptographic identity protection, community verification, and financial incentives.

## Overview

This platform enables whistleblowers to report misconduct anonymously while providing a community-driven verification system and financial rewards for validated reports. The system protects reporter identities through cryptographic hashing while ensuring accountability through a multi-stakeholder verification process.

## Key Features

### Anonymous Reporting
- Cryptographic identity protection for reporters
- Optional anonymity with hash-based identity generation
- Secure evidence storage using content hashing
- Support for multiple evidence attachments per report

### Community Verification
- Stake-based verification system requiring minimum 1 STX deposit
- Reputation scoring for community verifiers
- Consensus-based verification (minimum 3 votes required)
- 24-hour voting window for community review

### Financial Incentives
- Whistleblower rewards set at 10% of recovered funds
- Treasury system for reward distribution
- Verifier stake management and withdrawal
- Platform contribution mechanism

### Investigation Management
- Authorized investigator assignment system
- Case tracking and status updates
- Investigation progress monitoring
- Case closure procedures

## Architecture

### Core Data Structures

**Whistleblower Reports**
- Report metadata and status tracking
- Cryptographic identity protection
- Evidence hash storage
- Community voting tallies
- Reward calculation and distribution

**Community Verifiers**
- Stake amount and reputation scores
- Voting history and success rates
- Active status management
- Registration timestamps

**Evidence Storage**
- Multiple evidence piece support (up to 10 per report)
- Hash-based integrity verification
- Update timestamps and version tracking

### Access Control
- Platform administrators with full system access
- Authorized investigators for case management
- Community verifiers with voting rights
- Reporter-specific access to their submissions

## Usage

### For Whistleblowers

**Submit a Report**
```clarity
(submit-whistleblower-report 
  "Entity Name" 
  "Misconduct Category" 
  severity-level
  primary-evidence-hash
  description-hash
  request-anonymous-protection)
```

**Add Supporting Evidence**
```clarity
(append-supporting-evidence report-id additional-evidence-hash)
```

**Claim Rewards**
```clarity
(distribute-whistleblower-reward report-id)
```

### For Community Verifiers

**Register as Verifier**
```clarity
(register-as-community-verifier)
```

**Submit Verification Vote**
```clarity
(submit-community-verification-vote report-id verification-decision)
```

### For Administrators

**Assign Investigation**
```clarity
(assign-investigation-case report-id investigator-address)
```

**Set Reward Amount**
```clarity
(establish-whistleblower-reward report-id recovered-amount)
```

**Close Case**
```clarity
(close-investigation-case report-id)
```

## Report Lifecycle

1. **Submission** - Reporter submits initial report with evidence
2. **Community Review** - Verifiers vote within 24-hour window
3. **Verification** - Consensus reached (3+ votes) for validation
4. **Investigation** - Authorized investigators handle the case
5. **Reward Distribution** - Whistleblower receives financial compensation
6. **Case Closure** - Final status update and archival

## Severity Classifications

- **Minor (Level 1)** - Low-impact misconduct
- **Moderate (Level 2)** - Medium-impact violations
- **Serious (Level 3)** - High-impact misconduct
- **Critical (Level 4)** - Severe violations requiring immediate attention

## Security Features

### Identity Protection
- SHA-512 hashing for anonymous identities
- Reporter address never exposed in anonymous mode
- Evidence integrity verification through content hashing

### Economic Security
- Minimum stake requirements prevent spam
- Reputation system incentivizes honest verification
- Financial rewards align incentives with platform success

### Access Control
- Multi-level authorization system
- Role-based permissions for different user types
- Emergency withdrawal mechanisms for dispute resolution

## Platform Configuration

### Economic Parameters
- Minimum verifier stake: 1 STX
- Community voting window: 144 blocks (~24 hours)
- Minimum consensus threshold: 3 votes
- Whistleblower reward percentage: 10% of recovered funds
- Maximum funding limit: 1,000 STX per transaction

### System Limits
- Maximum evidence pieces per report: 10
- Maximum entity name length: 100 characters
- Maximum category name length: 50 characters

## Read-Only Functions

The contract provides comprehensive query capabilities:

- `get-whistleblower-report-details` - Retrieve full report information
- `get-community-verifier-profile` - View verifier statistics
- `get-platform-statistics` - Overall platform metrics
- `calculate-whistleblower-reward` - Compute potential rewards
- `check-investigator-authorization` - Verify user permissions

## Error Handling

The contract includes comprehensive error handling with specific error codes:

- `ERR-UNAUTHORIZED-ACCESS (u100)` - Permission denied
- `ERR-INVALID-REPORT-DATA (u101)` - Data validation failed
- `ERR-REPORT-NOT-FOUND (u102)` - Report does not exist
- `ERR-ALREADY-VERIFIED (u103)` - Duplicate verification attempt
- `ERR-INSUFFICIENT-VERIFICATION-STAKE (u104)` - Inadequate stake amount
- Additional error codes for various edge cases

## Deployment

The contract is designed for deployment on the Stacks blockchain and automatically initializes the deploying address with administrator and investigator privileges.

## Privacy Considerations

- Reporter identities are cryptographically protected
- Evidence is stored as hashes, not raw content
- Anonymous statistics tracking without identity correlation
- Secure reward distribution to original reporters

## Contributing

This platform relies on community participation for effective operation. Users can contribute by:

- Registering as community verifiers
- Contributing to the platform treasury
- Reporting misconduct through proper channels
- Participating in the verification process