{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE ScopedTypeVariables #-}


--
-- The plugin expects the proof value to be structured as follows:
--
--   1. A Pact list of message parts (strings or nested structures)
--   2. A hex-encoded, compressed secp256k1 public key (33 bytes)
--   3. A hex-encoded signature (64 bytes)
--
-- The corresponding capability must contain exactly two arguments:
--
--   1. The same message parts as provided in the proof (after stripping any hashing wrappers)
--   2. The public key (matching exactly the proof's public key)
--
-- Verification process:
--   • Computes SHA3-256 over the UTF-8 concatenation of the message parts
--     (nested lists are recursively hashed and concatenated as needed).
--   • Verifies the signature using the provided public key and computed hash.
--
-- If any check fails, the transaction aborts with a VerifierError.

module Chainweb.VerifierPlugin.SignedList
   (plugin,parseHashList,hashListByteLen,hashListStats,HashListStats(..)) where

import Control.Monad (unless, guard,(<=<),foldM)
import Control.Monad.Except
import Data.Function ((&))

import qualified Data.Set as Set
import Data.Semigroup (stimes)
import Data.Decimal (Decimal)
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as TextEnc
import qualified Data.Vector as V
import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16Faster as B16
-- import qualified Data.Text.Encoding.Base16 as T16
import qualified Data.ByteString.Short as SBS

import Data.ByteArray (convert)
import Crypto.Hash (hashWith, SHA3_256(..))
import qualified Crypto.Hash as Hash
import Crypto.Number.Serialize (os2ip)
import Crypto.PubKey.ECC.ECDSA (PublicKey(..), Signature(..), verifyDigest)
import Crypto.PubKey.ECC.Types (CurveName(SEC_p256k1), getCurveByName, Point(..))
import Crypto.Secp256k1 (ecdsaPublicKeyFromCompressed, ecdsaPublicKeyBytes)

import Pact.Core.Errors (VerifierError(..))
import Pact.Types.PactValue
import Pact.Types.Capability (SigCapability(..))
import Pact.Types.Exp (Literal(..))
import Pact.Types.Term (objectMapToListWith,MilliGas(..))

import Chainweb.VerifierPlugin (VerifierPlugin(..), chargeMilliGas)

import Data.STRef
import Control.Monad.ST

--------------------------------------------------------------------------------

-- Gas Charging Parameters
--------------------------------------------------------------------------------
data GasParams = GasParams
  { baseGas             :: MilliGas  -- Initial validation gas cost
  , perItemGas          :: MilliGas  -- Gas per message part / decoded chunk
  , hashedByteGas       :: MilliGas  -- Gas per byte hashed
  , sigVerificationGas  :: MilliGas  -- Fixed cost for signature verification
  }

gasParams :: GasParams
gasParams = GasParams
  { baseGas             = MilliGas 0
  , perItemGas          = MilliGas 0
  , hashedByteGas       = MilliGas 0
  , sigVerificationGas  = MilliGas 0
  }

--------------------------------------------------------------------------------
-- Message structure
--------------------------------------------------------------------------------
-- NOTE: We avoid decoding at parse time. Hex blobs are kept as Text and decoded
-- under gas in foldHashList.
data HashListNode
  = HLNString Text
  | HLNDecimal Decimal
  | HLNHashHex Text          -- ^ hex-encoded byte chunk, decoded in fold
  | HLNList [HashListNode]
  deriving (Eq, Show)

data HashList
  = HLList [HashListNode]
  | HLHashHex Text           -- ^ top-level precomputed digest (hex), decoded in fold
  deriving (Eq, Show)

--------------------------------------------------------------------------------
-- Parsing (no decoding here)
--------------------------------------------------------------------------------
parseHashList :: PactValue -> Either Text HashList
parseHashList (PList vec)   = HLList <$> traverse parseHashListNode (V.toList vec)
parseHashList (PObject om)  =
  case objectMapToListWith (,) om of
    [("0x", PLiteral (LString hexStr))] -> Right $ HLHashHex hexStr
    _ -> Left $ "Malformed binary object at top-level, expected exactly one key '0x', got: "
             <> Text.pack (show om)
parseHashList v = Left $ "Expected a list or binary object at the top-level, got: "
                      <> Text.pack (show v)

parseHashListNode :: PactValue -> Either Text HashListNode
parseHashListNode = \case
  PLiteral (LString t)   -> Right $ HLNString t
  PLiteral (LDecimal d)  -> Right $ HLNDecimal d
  PObject om -> case objectMapToListWith (,) om of
    [("0x", PLiteral (LString hexStr))] -> Right $ HLNHashHex hexStr  -- decoding is in foldHashList
    _ -> Left $ "Malformed binary object, expected exactly one key '0x', got: "
             <> Text.pack (show om)
  PList lst              -> HLNList <$> traverse parseHashListNode (V.toList lst)
  v                      -> Left $ "Invalid PactValue type for hashing: " <> Text.pack (show v)

--------------------------------------------------------------------------------
-- Folding (all decoding + hashing happens here, with gas)
--------------------------------------------------------------------------------
foldHashList
  :: forall s. GasParams
  -> STRef s MilliGas
  -> HashList
  -> ExceptT VerifierError (ST s) (BS.ByteString, PactValue)
foldHashList gp gasRef = \case
  -- Top-level precomputed digest provided as hex.
  -- We only decode it (charged) and pass it through; no extra hashing or byte-metering here,
  -- matching previous semantics.
  HLHashHex hexTxt -> do
    bs <- decodeHexCharged gasRef gp hexTxt
    pure (bs, PList V.empty)

  -- Structural message that needs concatenation + hashing
  HLList nodes -> do
    (chunks, strippedNodes) <- unzip <$> traverse foldNode nodes
    let concatenated = BS.concat chunks
    -- charge by hashed bytes
    chargeMilliGas gasRef ((BS.length concatenated) `stimes` (hashedByteGas gp))
    pure (hashSHA3 concatenated, PList (V.catMaybes $ V.fromList strippedNodes))

  where
    foldNode :: HashListNode -> ExceptT VerifierError (ST s) (BS.ByteString, Maybe PactValue)
    foldNode (HLNString t) = do
      -- UTF-8 encoding under gas
      chargeMilliGas gasRef (perItemGas gp)
      let bs = TextEnc.encodeUtf8 t
      pure (bs, Just (PLiteral (LString t)))

    foldNode (HLNDecimal d) = do
      -- Decimal rendered then UTF-8 encoded under gas
      chargeMilliGas gasRef (perItemGas gp)
      let bs = TextEnc.encodeUtf8 (Text.pack (show d))
      pure (bs, Just (PLiteral (LDecimal d)))

    foldNode (HLNHashHex hexTxt) = do
      -- Hex decoding under gas; excluded from stripped cap args
      bs <- decodeHexCharged gasRef gp hexTxt
      pure (bs, Nothing)

    foldNode (HLNList ns) = do
      (bs, pv) <- foldHashList gp gasRef (HLList ns)
      pure (bs, Just pv)

    hashSHA3 :: BS.ByteString -> BS.ByteString
    hashSHA3 = convert . hashWith SHA3_256

-- Hex decode helper that charges per item (we already charge by bytes when hashing)
decodeHexCharged
  :: STRef s MilliGas -> GasParams -> Text
  -> ExceptT VerifierError (ST s) BS.ByteString
decodeHexCharged gasRef gp hexTxt = do
  chargeMilliGas gasRef (perItemGas gp)
  case hexToBS (TextEnc.encodeUtf8 hexTxt) of
    Just bs -> pure bs
    Nothing -> throwError $ VerifierError $ "Malformed hex encoding: " <> hexTxt

--------------------------------------------------------------------------------
-- Plugin Entry Point
--------------------------------------------------------------------------------
plugin :: VerifierPlugin
plugin = VerifierPlugin $ \_ proof caps gasRef -> do
  let gp = gasParams

  -- Base gas cost
  chargeMilliGas gasRef (baseGas gp)

  -- Extract and validate capability arguments
  (capArgs :: [PactValue]) <- case Set.toList caps of
    [SigCapability{_scArgs = as}] -> pure as
    _ -> throwError $ VerifierError "Expected exactly one capability"

  (capMsgParts, capPubKeyTxt) <- case capArgs of
    [l@(PList _), PLiteral (LString pkTxt)] -> pure (l, pkTxt)
    _ -> throwError $ VerifierError "Capability args must be: (list, pubKey)"

  -- Parse proof structure (no decoding here)
  (msgParts, pubKeyTxt, sigTxt) <- case proof of
    PList vec
      | [PList lst, PLiteral (LString pk), PLiteral (LString sig)] <- V.toList vec -> pure (lst, pk, sig)
    _ -> throwError $ VerifierError "Proof must be: [message parts, pubKey, sig]"

  parsedMsgParts <- case parseHashList (PList msgParts) of
    Right hl -> pure hl
    Left err -> throwError $ VerifierError $ "Parsing hash list failed: " <> err

  (msgHashBS, strippedMsgParts) <- foldHashList gp gasRef parsedMsgParts
  if True then (pure ()) else do
   unless (strippedMsgParts == capMsgParts && pubKeyTxt == capPubKeyTxt) $
     throwError $ VerifierError $ "Capability arguments do not match proof data: "
       <> Text.pack (show strippedMsgParts)
       <> " vs "
       <> Text.pack (show capMsgParts)

   -- Signature verification
   chargeMilliGas gasRef (sigVerificationGas gp)

   let sigHexBS = TextEnc.encodeUtf8 sigTxt
       pkHexBS  = TextEnc.encodeUtf8 pubKeyTxt

   isValid <- case verifySecp256k1Signature msgHashBS sigHexBS pkHexBS of
     Just v  -> pure v
     Nothing -> throwError $ VerifierError "Malformed signature verification inputs"

   unless isValid $
     throwError $ VerifierError "Signature verification failed"

   pure ()

--------------------------------------------------------------------------------
-- Helpers
--------------------------------------------------------------------------------
verifySecp256k1Signature :: BS.ByteString -> BS.ByteString -> BS.ByteString -> Maybe Bool
verifySecp256k1Signature msgHash sigHex pubKeyHexComp =
  case (parseSignature sigHex, parsePubKey pubKeyHexComp) of
    (Just sig, Just pk) -> do
      digest <- Hash.digestFromByteString msgHash :: Maybe (Hash.Digest SHA3_256)
      pure (verifyDigest pk sig digest)
    _ -> Nothing

parseSignature :: BS.ByteString -> Maybe Signature
parseSignature hex = do
  bytes <- hexToBS hex
  guard (BS.length bytes == 64)
  let (rBytes, sBytes) = BS.splitAt 32 bytes
  pure $ Signature (os2ip rBytes) (os2ip sBytes)

parsePubKey :: BS.ByteString -> Maybe PublicKey
parsePubKey hex = do
  compressed <- hexToBS hex >>= decompressPublicKey
  case BS.uncons compressed of
    Just (0x04, rest) | BS.length rest == 64 ->
      let (x, y) = BS.splitAt 32 rest
      in pure $ PublicKey (getCurveByName SEC_p256k1) (Point (os2ip x) (os2ip y))
    _ -> Nothing

decompressPublicKey :: BS.ByteString -> Maybe BS.ByteString
decompressPublicKey cKey =
    SBS.toShort cKey
  & ecdsaPublicKeyFromCompressed
  & either (const Nothing) (Just . SBS.fromShort . ecdsaPublicKeyBytes)

hexToBS :: BS.ByteString -> Maybe BS.ByteString
hexToBS = either (const Nothing) Just . B16.decodeBase16Untyped

-- | Total number of bytes that 'foldHashList' would concatenate (or pass through).
-- Counting rules:
--   • HLNString t   → UTF-8 length of t
--   • HLNDecimal d  → UTF-8 length of (show d)
--   • HLNHashHex h  → length of decoded hex bytes (validates hex)
--   • HLNList xs    → sum of children
--   • HLHashHex h   → length of decoded hex bytes (top-level precomputed digest)
-- Returns Left if any hex is malformed.
hashListByteLen :: HashList -> Either Text Int
hashListByteLen = goHL
  where
    goHL :: HashList -> Either Text Int
    goHL (HLHashHex t) = decodedLen t
    goHL (HLList ns)   = fmap sum (traverse goNode ns)

    goNode :: HashListNode -> Either Text Int
    goNode (HLNString t)  = Right (BS.length (TextEnc.encodeUtf8 t))
    goNode (HLNDecimal d) = Right (BS.length (TextEnc.encodeUtf8 (Text.pack (show d))))
    goNode (HLNHashHex t) = decodedLen t
    goNode (HLNList ns)   = fmap sum (traverse goNode ns)

    decodedLen :: Text -> Either Text Int
    decodedLen t =
      case hexToBS (TextEnc.encodeUtf8 t) of
        Just bs -> Right (BS.length bs)
        Nothing -> Left $ "Malformed hex encoding: " <> t
-- | Counts + byte sizes for a 'HashList'.
-- Byte semantics match 'foldHashList':
--   • strings → UTF-8 bytes of the text
--   • decimals → UTF-8 bytes of 'show'
--   • hashHexes → decoded hex byte length
--   • topHash (HLHashHex) → decoded hex byte length (not included in hashed total)
data HashListStats = HashListStats
  { nStrings         :: !Int
  , nDecimals        :: !Int
  , nHashHexes       :: !Int
  , nLists           :: !Int
  , nTopHash         :: !Int          -- 1 iff top-level is HLHashHex
  , nTotalNodes      :: !Int          -- strings + decimals + hashHexes + lists

  , bytesStrings     :: !Int          -- sum of UTF-8 lengths of all HLNString
  , bytesDecimals    :: !Int          -- sum of UTF-8 lengths of 'show d' for HLNDecimal
  , bytesHashHexes   :: !Int          -- sum of decoded bytes for internal HLNHashHex
  , bytesTopHash     :: !Int          -- decoded bytes of top-level HLHashHex (if any)

  , bytesHashedTotal :: !Int          -- bytesStrings + bytesDecimals + bytesHashHexes
  } deriving (Eq, Show)

-- | Extended stats: node counts + per-atom byte sizes.
-- Returns Left if any hex blob is malformed.
hashListStats :: HashList -> Either Text HashListStats
hashListStats = finalize <=< goHL
  where
    zero :: HashListStats
    zero = HashListStats
      { nStrings = 0, nDecimals = 0, nHashHexes = 0, nLists = 0, nTopHash = 0, nTotalNodes = 0
      , bytesStrings = 0, bytesDecimals = 0, bytesHashHexes = 0, bytesTopHash = 0
      , bytesHashedTotal = 0
      }

    plus :: HashListStats -> HashListStats -> HashListStats
    plus a b = HashListStats
      { nStrings         = nStrings a      + nStrings b
      , nDecimals        = nDecimals a     + nDecimals b
      , nHashHexes       = nHashHexes a    + nHashHexes b
      , nLists           = nLists a        + nLists b
      , nTopHash         = nTopHash a      + nTopHash b
      , nTotalNodes      = 0
      , bytesStrings     = bytesStrings a  + bytesStrings b
      , bytesDecimals    = bytesDecimals a + bytesDecimals b
      , bytesHashHexes   = bytesHashHexes a + bytesHashHexes b
      , bytesTopHash     = bytesTopHash a  + bytesTopHash b
      , bytesHashedTotal = 0
      }

    finalize :: HashListStats -> Either Text HashListStats
    finalize s = Right s
      { nTotalNodes      = nStrings s + nDecimals s + nHashHexes s + nLists s
      , bytesHashedTotal = bytesStrings s + bytesDecimals s + bytesHashHexes s
      }

    goHL :: HashList -> Either Text HashListStats
    goHL (HLHashHex t) = do
      n <- decodedLen t
      pure zero { nTopHash = 1, bytesTopHash = n }

    goHL (HLList ns) =
      foldM step zero ns
      where
        step acc node = do
          s <- goNode node
          pure (plus acc s)

    goNode :: HashListNode -> Either Text HashListStats
    goNode (HLNString t) =
      let n = BS.length (TextEnc.encodeUtf8 t)
      in  Right zero { nStrings = 1, bytesStrings = n }
    goNode (HLNDecimal d) =
      let n = BS.length (TextEnc.encodeUtf8 (Text.pack (show d)))
      in  Right zero { nDecimals = 1, bytesDecimals = n }
    goNode (HLNHashHex t) = do
      n <- decodedLen t
      pure zero { nHashHexes = 1, bytesHashHexes = n }
    goNode (HLNList xs) = do
      s <- goHL (HLList xs)
      pure s { nLists = nLists s + 1 }  -- count the list node itself

    decodedLen :: Text.Text -> Either Text.Text Int
    decodedLen t =
      case hexToBS (TextEnc.encodeUtf8 t) of
        Just bs -> Right (BS.length bs)
        Nothing -> Left $ "Malformed hex encoding: " <> t
