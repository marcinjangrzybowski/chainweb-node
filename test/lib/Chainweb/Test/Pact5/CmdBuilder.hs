{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE TupleSections #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE ViewPatterns #-}

module Chainweb.Test.Pact5.CmdBuilder where

import Pact.Types.ChainMeta qualified as Pact4
import Pact.Types.Command qualified as Pact4
import Pact.JSON.Legacy.Value qualified as J
import Chainweb.Pact4.Transaction qualified as Pact4
import Control.Lens hiding ((.=))
import Pact.Core.Command.Types
import Data.Text (Text)
import GHC.Generics
import Pact.Core.Capabilities
import Pact.Core.Guards
import Pact.Core.Verifiers
import Pact.Core.Command.RPC
import Pact.Core.ChainData
import Pact.Core.Gas.Types
import Control.Exception.Safe
import Control.Monad.IO.Class
import Chainweb.Time
import Chainweb.Version
import qualified Chainweb.ChainId as Chainweb
import Data.ByteString (ByteString)
import qualified Chainweb.Pact5.Transaction as Pact5
import qualified Data.Text.Encoding as T
import Chainweb.Utils
import Data.Maybe
import Pact.Core.Command.Crypto
import Pact.Core.Command.Util
import qualified Data.Text as T
import Pact.Core.Names (Field(..), QualifiedName(..), ModuleName(..), NamespaceName(..), DefPactId, VerifierName(..))
import Pact.Core.PactValue
import Pact.Core.Signer
import qualified Data.Set as Set
import Pact.Core.StableEncoding
import Chainweb.Pact.RestAPI.Server (validatePact5Command)
import Pact.Core.Command.Client (ApiKeyPair (..), mkCommandWithDynKeys)
import System.Random
import Control.Monad
import Data.Vector qualified as Vector
import Data.Map.Strict qualified as Map
import Data.Aeson qualified as Aeson


type TextKeyPair = (Text,Text)

sender00 :: TextKeyPair
sender00 = ("368820f80c324bbc7c2b0610688a7da43e39f91d118732671cd9c7500ff43cca"
           ,"251a920c403ae8c8f65f59142316af3c82b631fba46ddea92ee8c95035bd2898")

sender01 :: TextKeyPair
sender01 = ("6be2f485a7af75fedb4b7f153a903f7e6000ca4aa501179c91a2450b777bd2a7"
           ,"2beae45b29e850e6b1882ae245b0bab7d0689ebdd0cd777d4314d24d7024b4f7")

sender02WebAuthnPrefixed :: TextKeyPair
sender02WebAuthnPrefixed =
           ("WEBAUTHN-a4010103272006215820c18831c6f15306d6271e154842906b68f26c1af79b132dde6f6add79710303bf"
           ,"fecd4feb1243d715d095e24713875ca76c476f8672ec487be8e3bc110dd329ab")

sender02WebAuthn :: TextKeyPair
sender02WebAuthn =
           ("a4010103272006215820c18831c6f15306d6271e154842906b68f26c1af79b132dde6f6add79710303bf"
           ,"fecd4feb1243d715d095e24713875ca76c476f8672ec487be8e3bc110dd329ab")

sender03WebAuthn :: TextKeyPair
sender03WebAuthn =
           ("a4010103272006215820ad72392508272b4c45536976474cdd434e772bfd630738ee9aac7343e7222eb6"
           ,"ebe7d1119a53863fa64be7347d82d9fcc9ebeb8cbbe480f5e8642c5c36831434")

allocation00KeyPair :: TextKeyPair
allocation00KeyPair =
    ( "d82d0dcde9825505d86afb6dcc10411d6b67a429a79e21bda4bb119bf28ab871"
    , "c63cd081b64ae9a7f8296f11c34ae08ba8e1f8c84df6209e5dee44fa04bcb9f5"
    )

-- | Make trivial keyset data
mkKeySetData :: Text -> [TextKeyPair] -> PactValue
mkKeySetData name keys = PObject $ Map.singleton (Field name) $ PList (Vector.fromList $ map (PString . fst) keys)

sender00Ks :: KeySet
sender00Ks = KeySet
    (Set.fromList [PublicKeyText $ fst sender00])
    KeysAll


-- | Pair a 'Signer' with private key.
data CmdSigner = CmdSigner
  { _csSigner :: !Signer
  , _csPrivKey :: !Text
  } deriving (Eq,Show,Ord,Generic)
makeLenses ''CmdSigner

-- | Make ED25519 signer.
mkEd25519Signer :: Text -> Text -> [CapToken QualifiedName PactValue] -> CmdSigner
mkEd25519Signer pubKey privKey caps = CmdSigner
  { _csSigner = signer
  , _csPrivKey = privKey
  }
  where
    signer = Signer
      { _siScheme = Nothing
      , _siPubKey = pubKey
      , _siAddress = Nothing
      , _siCapList = SigCapability <$> caps }

mkEd25519Signer' :: TextKeyPair -> [CapToken QualifiedName PactValue] -> CmdSigner
mkEd25519Signer' (pub,priv) = mkEd25519Signer pub priv

mkWebAuthnSigner :: Text -> Text -> [CapToken QualifiedName PactValue] -> CmdSigner
mkWebAuthnSigner pubKey privKey caps = CmdSigner
  { _csSigner = signer
  , _csPrivKey = privKey
  }
  where
    signer = Signer
      { _siScheme = Just WebAuthn
      , _siPubKey = pubKey
      , _siAddress = Nothing
      , _siCapList = SigCapability <$> caps }

mkWebAuthnSigner' :: TextKeyPair -> [CapToken QualifiedName PactValue] -> CmdSigner
mkWebAuthnSigner' (pub, priv) caps = mkWebAuthnSigner pub priv caps

-- | Chainweb-oriented command builder.
data CmdBuilder = CmdBuilder
  { _cbSigners :: ![CmdSigner]
  , _cbVerifiers :: ![Verifier ParsedVerifierProof]
  , _cbRPC :: !(PactRPC Text)
  , _cbNonce :: !(Maybe Text)
  , _cbChainId :: !Text
  , _cbSender :: !Text
  , _cbGasLimit :: !GasLimit
  , _cbGasPrice :: !GasPrice
  , _cbTTL :: !TTLSeconds
  , _cbCreationTime :: !(Maybe TxCreationTime)
  } deriving (Eq,Show,Generic)
makeLenses ''CmdBuilder

-- | Make code-only Exec PactRPC
mkExec' :: Text -> PactRPC Text
mkExec' ecode = mkExec ecode (PObject mempty)

-- | Make Exec PactRPC
mkExec :: Text -> PactValue -> PactRPC Text
mkExec ecode edata = Exec $ ExecMsg ecode edata

mkCont :: ContMsg -> PactRPC Text
mkCont = Continuation

mkContMsg :: DefPactId -> Int -> ContMsg
mkContMsg pid step = ContMsg
  { _cmPactId = pid
  , _cmStep = step
  , _cmRollback = False
  , _cmData = PObject mempty
  , _cmProof = Nothing }

-- | Default builder.
defaultCmd :: Chainweb.ChainId -> CmdBuilder
defaultCmd cid = CmdBuilder
  { _cbSigners = [mkEd25519Signer' sender00 []]
  , _cbVerifiers = []
  , _cbRPC = mkExec' "1"
  , _cbNonce = Nothing
  , _cbChainId = chainIdToText cid
  , _cbSender = "sender00"
  , _cbGasLimit = GasLimit (Gas 10_000)
  , _cbGasPrice = GasPrice 0.000_1
  , _cbTTL = TTLSeconds 300 -- 5 minutes
  , _cbCreationTime = Nothing
  }


-- | Example verifier value for the @signed_list@ verifier plugin.
--
-- This uses a minimal proof consisting of two pre-hashed message
-- parts, along with a public key and signature that correspond to the
-- provided capability arguments.  It can be used in tests that need a
-- concrete 'Verifier' exercising the 'SignedList' verifier.
exampleSignedListVerifier :: Verifier ParsedVerifierProof
exampleSignedListVerifier = Verifier (VerifierName "signed_list") proof [SigCapability cap]
  where

    l = PList $ Vector.fromList [ PObject (Map.singleton (Field "0x") (PString msg0))
          , PObject (Map.singleton (Field "0x") (PString msg1))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "11")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "12")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "13")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "15")))
          ]
    
    proof = ParsedVerifierProof $ PList $ Vector.fromList
      [ PList $ Vector.fromList
          (take 7 [ l
          , l
          , l
          , l
          , l
          , l
          , l
          , l
          , l
          ])
      , PString pubKey
      , PString sig
      ]

    pubKey = "02fd7923740a775c95ce17e9bb7239ff9096689f70db9263a7efb9a9ad08e9fed7"
    sig    = "db96110667579fd876c6b74d8fd848d29d0fb22f114c912202661010a27ef5087b3c9e33fc9af83e1f025e7d180612c7fc0c5f847a61e348dd35309855b29a44"
    msg0   = "faf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825d"
    msg1   = "e8a6bc590ed71a70e2507ad842a237cf55bbb751abb38fca61c0c83c4b07bd5f"

    cap = CapToken qn [PList $ Vector.fromList (take 7 $ repeat (PList $ Vector.empty)) , PString pubKey]
    qn  = QualifiedName "K" (ModuleName "m" (Just (NamespaceName "free")))


-- | Generate an @n@-deep tree with @m@ branches per level, placing the same
-- hashed message string in every leaf.  Leaves are encoded as
-- @{'0x': <hash>}@ objects to mirror the format used by
-- 'exampleSignedListVerifier'.
mkSignedListTree :: Int -> Int -> Int -> Int -> Text -> PactValue
mkSignedListTree l 0 _ 0 h = PList $ Vector.replicate l (PString h)
mkSignedListTree l 0 _ 1 _ = PList $ Vector.fromList 
 [PObject (Map.fromList [("0x", PString
                           (mconcat
                             (replicate l "faf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825dfaf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825d")))])] 
mkSignedListTree l 0 _ 2 _ = PList $ Vector.replicate l 
 (PObject (Map.fromList [("0x",
            PString ("faf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825dfaf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825d"))]))
mkSignedListTree l d m k h =
  PList $ Vector.replicate m (mkSignedListTree l (d - 1) m k h)

-- | Variant of 'exampleSignedListVerifier' that uses a nested tree of hashed
-- message parts as its proof element.  The tree has depth @n@ and @m@ branches
-- at every level, with identical hashes in all leaves.
exampleSignedListVerifierTree :: Int -> Int -> Int -> Int -> Verifier ParsedVerifierProof
exampleSignedListVerifierTree l n m k =
  Verifier (VerifierName "signed_list") proof [SigCapability cap]
  where
    proof = ParsedVerifierProof $ PList $ Vector.fromList
      [ val
      , PString pubKey
      , PString sig
      ]

    val = mkSignedListTree l n m k msg0

    pubKey = "02fd7923740a775c95ce17e9bb7239ff9096689f70db9263a7efb9a9ad08e9fed7"
    sig    = "db96110667579fd876c6b74d8fd848d29d0fb22f114c912202661010a27ef5087b3c9e33fc9af83e1f025e7d180612c7fc0c5f847a61e348dd35309855b29a44"
    msg0   = "faf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825d"

    cap = CapToken qn [val , PString pubKey]
    qn  = QualifiedName "K" (ModuleName "m" (Just (NamespaceName "free")))


-- | Default builder.
verifierCmd :: Int -> Int -> Int -> Chainweb.ChainId -> CmdBuilder
verifierCmd l m k cid = CmdBuilder
  { _cbSigners = [mkEd25519Signer' sender00 []]
  , _cbVerifiers = [exampleSignedListVerifierTree l 3 m k]
  , _cbRPC = mkExec' "1"
  , _cbNonce = Nothing
  , _cbChainId = chainIdToText cid
  , _cbSender = "sender00"
  , _cbGasLimit = GasLimit (Gas 10_000)
  , _cbGasPrice = GasPrice 0.000_1
  , _cbTTL = TTLSeconds 300 -- 5 minutes
  , _cbCreationTime = Nothing
  }


-- | Build parsed + verified Pact command
-- TODO: Use the new `assertPact4Command` function.
buildCwCmd :: (MonadThrow m, MonadIO m) => ChainwebVersion -> CmdBuilder -> m Pact5.Transaction
buildCwCmd v cmd = buildTextCmd v cmd >>= \(c :: Command Text) ->
  case validatePact5Command v c of
    Left err -> throwM $ userError $ "buildCwCmd failed: " ++ err
    Right cmd' -> return cmd'

-- | Build a Pact4 command without parsing it. This can be useful for inserting txs directly into the mempool for testing.
buildCwCmdNoParse :: forall m. (MonadThrow m, MonadIO m) => ChainwebVersion -> CmdBuilder -> m Pact4.UnparsedTransaction
buildCwCmdNoParse v cmd = do
  cmd5 <- buildTextCmd v cmd
  cmd4 <- case Aeson.fromJSON @(Pact4.Command Text) $ J._getLegacyValue $ J.toLegacyJsonViaEncode cmd5 of
    Aeson.Error e -> throwM $ userError $ "buildCwCmdNoParse failed: " ++ e
    Aeson.Success c -> return c

  let decodePayload :: ByteString -> m (Pact4.Payload Pact4.PublicMeta Text)
      decodePayload bs = case Aeson.eitherDecodeStrict' bs of
        Left err -> throwM $ userError $ "buildCwCmdNoParse failed to decode json payload: " ++ err
        Right payload -> return payload

  let payloadBytes = T.encodeUtf8 $ Pact4._cmdPayload cmd4
  payload <- decodePayload payloadBytes
  return $ Pact4.mkPayloadWithText $ fmap (\_ -> (payloadBytes, payload)) cmd4

-- | Build unparsed, unverified command
--
buildTextCmd :: (MonadThrow m, MonadIO m) => ChainwebVersion -> CmdBuilder -> m (Command Text)
buildTextCmd v = fmap (fmap T.decodeUtf8) . buildRawCmd v

-- | Build a raw bytestring command
--
buildRawCmd :: (MonadThrow m, MonadIO m) => ChainwebVersion -> CmdBuilder -> m (Command ByteString)
buildRawCmd v CmdBuilder{..} = do
    kps <- liftIO $ traverse mkDynKeyPairs _cbSigners
    nonce <- liftIO $ maybe (fmap T.pack $ replicateM 10 $ randomRIO ('a', 'z')) return _cbNonce
    creationTime <- liftIO $ do
      case _cbCreationTime of
        Nothing -> do
          Time timespan <- getCurrentTimeIntegral @Integer
          pure (TxCreationTime $ fromIntegral $ timeSpanToSeconds timespan)
        Just t -> do
          return t
    let pm = PublicMeta
          { _pmChainId = cid
          , _pmSender = _cbSender
          , _pmGasLimit = _cbGasLimit
          , _pmGasPrice = _cbGasPrice
          , _pmTTL = _cbTTL
          , _pmCreationTime = creationTime
          }
    cmd <- liftIO $ mkCommandWithDynKeys kps _cbVerifiers (StableEncoding pm) nonce (Just nid) _cbRPC
    pure cmd
  where
    nid = NetworkId (sshow v)
    cid = ChainId _cbChainId

dieL :: MonadThrow m => [Char] -> Either [Char] a -> m a
dieL msg = either (\s -> throwM $ userError $ msg ++ ": " ++ s) return

mkDynKeyPairs :: MonadThrow m => CmdSigner -> m (DynKeyPair, [SigCapability])
mkDynKeyPairs (CmdSigner Signer{..} privKey) =
  case (fromMaybe ED25519 _siScheme, _siPubKey, privKey) of
    (ED25519, pub, priv) -> do
      pub' <- either diePubKey return $ parseEd25519PubKey =<< parseB16TextOnly pub
      priv' <- either diePrivKey return $ parseEd25519SecretKey =<< parseB16TextOnly priv
      return $ (DynEd25519KeyPair (pub', priv'), _siCapList)

    (WebAuthn, pub, priv) -> do
      let (pubKeyStripped, wasPrefixed) = fromMaybe
            (pub, WebAuthnPubKeyBare)
            ((,WebAuthnPubKeyPrefixed) <$> T.stripPrefix webAuthnPrefix pub)
      pubWebAuthn <-
        either diePubKey return (parseWebAuthnPublicKey =<< parseB16TextOnly pubKeyStripped)
      privWebAuthn <-
        either diePrivKey return (parseWebAuthnPrivateKey =<< parseB16TextOnly priv)
      return $ (DynWebAuthnKeyPair wasPrefixed pubWebAuthn privWebAuthn, _siCapList)
  where
    diePubKey str = error $ "pubkey: " <> str
    diePrivKey str = error $ "privkey: " <> str

toApiKp :: MonadThrow m => CmdSigner -> m ApiKeyPair
toApiKp (CmdSigner Signer{..} privKey) = do
  sk <- dieL "private key" $ parseB16TextOnly privKey
  pk <- dieL "public key" $ parseB16TextOnly _siPubKey
  let keyPair = ApiKeyPair (PrivBS sk) (Just (PubBS pk)) _siAddress _siScheme (Just _siCapList)
  return $! keyPair
