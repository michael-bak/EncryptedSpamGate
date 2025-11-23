// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title EncryptedSpamGateLite
 * @notice Ultra-minimal secret spam filter for an L2 messenger on Zama FHEVM.
 *
 * Rules (encrypted per room):
 *  - maxLinks (u8)          : links       <= maxLinks
 *  - maxMentions (u8)       : mentions    <= maxMentions
 *  - maxAttachments (u8)    : attachments <= maxAttachments
 *  - maxMessageLength (u16) : length      <= maxMessageLength
 *  - maxToxicityScore (u16) : toxicity    <= maxToxicityScore
 *  - minAccountAgeDays(u16) : accountAge  >= minAccountAgeDays
 *  - minPassRules (u8)      : number of passed rules >= minPassRules
 *
 * Input features are encrypted; the contract returns an encrypted verdict (ebool):
 *   allow = 1 (pass) / 0 (block). Decrypt rights -> msg.sender.
 *
 * Notes:
 *  - Only official Zama libs are used.
 *  - No FHE ops in view/pure.
 *  - Keep events tiny to avoid "stack too deep".
 */

import {
    FHE,
    ebool,
    euint8,
    euint16,
    externalEuint8,
    externalEuint16
} from "@fhevm/solidity/lib/FHE.sol";

import { ZamaEthereumConfig } from "@fhevm/solidity/config/ZamaConfig.sol";

contract EncryptedSpamGateLite is ZamaEthereumConfig {
    /* ───── Ownable ───── */
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "Not owner"); _; }

    constructor() { owner = msg.sender; }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero owner");
        owner = newOwner;
    }

    /* ───── Storage ───── */
    struct RoomRules {
        bool    exists;
        euint8  maxLinks;
        euint8  maxMentions;
        euint8  maxAttachments;
        euint16 maxMessageLength;
        euint16 maxToxicityScore;
        euint16 minAccountAgeDays;
        euint8  minPassRules;
    }
    mapping(uint256 => RoomRules) private _rules;

    /* ───── Minimal events (tiny payloads to reduce stack pressure) ───── */
    event RoomRulesSet(uint256 indexed roomId);
    event MessageScored(uint256 indexed roomId, bytes32 indexed messageHash, bytes32 verdictHandle);

    function version() external pure returns (string memory) {
        return "EncryptedSpamGateLite/1.0.0";
    }

    function hasRoom(uint256 roomId) external view returns (bool) {
        return _rules[roomId].exists;
    }

    /* ───── Admin: encrypted setup ───── */
    function setRoomRulesEncrypted(
        uint256         roomId,
        externalEuint8  maxLinksExt,
        externalEuint8  maxMentionsExt,
        externalEuint8  maxAttachmentsExt,
        externalEuint16 maxMessageLengthExt,
        externalEuint16 maxToxicityScoreExt,
        externalEuint16 minAccountAgeDaysExt,
        externalEuint8  minPassRulesExt,
        bytes calldata  proof
    ) external onlyOwner {
        require(roomId != 0, "Bad roomId");
        require(proof.length > 0, "Empty proof");
        _rules[roomId].exists = true;

        { euint8 v = FHE.fromExternal(maxLinksExt, proof);         FHE.allowThis(v); _rules[roomId].maxLinks = v; }
        { euint8 v = FHE.fromExternal(maxMentionsExt, proof);      FHE.allowThis(v); _rules[roomId].maxMentions = v; }
        { euint8 v = FHE.fromExternal(maxAttachmentsExt, proof);   FHE.allowThis(v); _rules[roomId].maxAttachments = v; }
        { euint16 v = FHE.fromExternal(maxMessageLengthExt, proof);FHE.allowThis(v); _rules[roomId].maxMessageLength = v; }
        { euint16 v = FHE.fromExternal(maxToxicityScoreExt, proof);FHE.allowThis(v); _rules[roomId].maxToxicityScore = v; }
        { euint16 v = FHE.fromExternal(minAccountAgeDaysExt, proof);FHE.allowThis(v);_rules[roomId].minAccountAgeDays = v; }
        { euint8 v = FHE.fromExternal(minPassRulesExt, proof);     FHE.allowThis(v); _rules[roomId].minPassRules = v; }

        emit RoomRulesSet(roomId);
    }

    /* ───── Admin: plain setup (dev/demo only) ───── */
    function setRoomRulesPlain(
        uint256 roomId,
        uint8   maxLinks,
        uint8   maxMentions,
        uint8   maxAttachments,
        uint16  maxMessageLength,
        uint16  maxToxicityScore,
        uint16  minAccountAgeDays,
        uint8   minPassRules
    ) external onlyOwner {
        require(roomId != 0, "Bad roomId");
        _rules[roomId].exists = true;

        { euint8 v = FHE.asEuint8(maxLinks);          FHE.allowThis(v); _rules[roomId].maxLinks = v; }
        { euint8 v = FHE.asEuint8(maxMentions);       FHE.allowThis(v); _rules[roomId].maxMentions = v; }
        { euint8 v = FHE.asEuint8(maxAttachments);    FHE.allowThis(v); _rules[roomId].maxAttachments = v; }
        { euint16 v = FHE.asEuint16(maxMessageLength);FHE.allowThis(v); _rules[roomId].maxMessageLength = v; }
        { euint16 v = FHE.asEuint16(maxToxicityScore);FHE.allowThis(v); _rules[roomId].maxToxicityScore = v; }
        { euint16 v = FHE.asEuint16(minAccountAgeDays);FHE.allowThis(v);_rules[roomId].minAccountAgeDays = v; }
        { euint8 v = FHE.asEuint8(minPassRules);      FHE.allowThis(v); _rules[roomId].minPassRules = v; }

        emit RoomRulesSet(roomId);
    }

    /* ───── Optional utilities ───── */
    function makeRoomRulesPublic(uint256 roomId) external onlyOwner {
        RoomRules storage r = _rules[roomId];
        require(r.exists, "Room not set");
        FHE.makePubliclyDecryptable(r.maxLinks);
        FHE.makePubliclyDecryptable(r.maxMentions);
        FHE.makePubliclyDecryptable(r.maxAttachments);
        FHE.makePubliclyDecryptable(r.maxMessageLength);
        FHE.makePubliclyDecryptable(r.maxToxicityScore);
        FHE.makePubliclyDecryptable(r.minAccountAgeDays);
        FHE.makePubliclyDecryptable(r.minPassRules);
    }

    function clearRoom(uint256 roomId) external onlyOwner {
        RoomRules storage r = _rules[roomId];
        require(r.exists, "Room not set");
        r.exists = false;
        emit RoomRulesSet(roomId);
    }

    /* ───── Scoring endpoint ───── */
    function scoreMessage(
        uint256         roomId,
        bytes32         messageHash,
        externalEuint8  linksExt,
        externalEuint8  mentionsExt,
        externalEuint8  attachmentsExt,
        externalEuint16 lengthExt,
        externalEuint16 toxicityExt,
        externalEuint16 accountAgeExt,
        bytes calldata  proof
    ) external returns (ebool allowCt) {
        RoomRules storage r = _rules[roomId];
        require(r.exists, "Room not set");
        require(proof.length > 0, "Empty proof");

        euint8 total = FHE.asEuint8(0);

        { euint8 v = FHE.fromExternal(linksExt, proof);     ebool ok = FHE.le(v, r.maxLinks);            total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }
        { euint8 v = FHE.fromExternal(mentionsExt, proof);  ebool ok = FHE.le(v, r.maxMentions);         total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }
        { euint8 v = FHE.fromExternal(attachmentsExt, proof);ebool ok = FHE.le(v, r.maxAttachments);     total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }
        { euint16 v = FHE.fromExternal(lengthExt, proof);   ebool ok = FHE.le(v, r.maxMessageLength);    total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }
        { euint16 v = FHE.fromExternal(toxicityExt, proof); ebool ok = FHE.le(v, r.maxToxicityScore);    total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }
        { euint16 v = FHE.fromExternal(accountAgeExt, proof);ebool ok = FHE.ge(v, r.minAccountAgeDays);  total = FHE.add(total, FHE.select(ok, FHE.asEuint8(1), FHE.asEuint8(0))); }

        allowCt = FHE.ge(total, r.minPassRules);
        FHE.allow(allowCt, msg.sender);
        FHE.allowThis(allowCt);

        bytes32 handle = FHE.toBytes32(allowCt);
        emit MessageScored(roomId, messageHash, handle);

        return allowCt;
    }

    /* ───── Debug (optional) ───── */
    function selfTestProof16(externalEuint16 valueExt, bytes calldata proof) external returns (bytes32) {
        euint16 v = FHE.fromExternal(valueExt, proof);
        FHE.allowThis(v);
        return FHE.toBytes32(v);
    }

    function selfTestProof8(externalEuint8 valueExt, bytes calldata proof) external returns (bytes32) {
        euint8 v = FHE.fromExternal(valueExt, proof);
        FHE.allowThis(v);
        return FHE.toBytes32(v);
    }
}
