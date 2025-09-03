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

module Chainweb.Test.Pact5.VerifierCmdBuilder where

import Data.Text (Text)
import qualified Data.Text as T
import Pact.Core.Capabilities
import Pact.Core.Verifiers
import Pact.Core.ChainData
import Pact.Core.Gas.Types

import qualified Chainweb.ChainId as Chainweb
import Pact.Core.Names (Field(..), QualifiedName(..), ModuleName(..), NamespaceName(..), VerifierName(..))
import Pact.Core.PactValue
import Pact.Core.Signer

import Data.Vector qualified as Vector
import Data.Map.Strict qualified as Map

import Chainweb.Test.Pact5.CmdBuilder

import System.Random

import Control.Monad (replicateM)
import Data.Char      (intToDigit)

--------------------------------------------------------------------------------
-- Example, helpers, and constructors
--------------------------------------------------------------------------------

-- | Example verifier value for the @signed_list@ verifier plugin (unchanged).
exampleSignedListVerifier :: Verifier ParsedVerifierProof
exampleSignedListVerifier = Verifier (VerifierName "signed_list") proof [SigCapability cap]
  where
    l = PList $ Vector.fromList
          [ PObject (Map.singleton (Field "0x") (PString msg0))
          , PObject (Map.singleton (Field "0x") (PString msg1))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "11")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "12")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "13")))
          , PObject (Map.singleton (Field "0x") (PString (msg0 <> "15")))
          ]

    proof = ParsedVerifierProof $ PList $ Vector.fromList
      [ PList $ Vector.fromList (take 7 (repeat l))
      , PString pubKey
      , PString sig
      ]

    pubKey = "02fd7923740a775c95ce17e9bb7239ff9096689f70db9263a7efb9a9ad08e9fed7"
    sig    = "db96110667579fd876c6b74d8fd848d29d0fb22f114c912202661010a27ef5087b3c9e33fc9af83e1f025e7d180612c7fc0c5f847a61e348dd35309855b29a44"
    msg0   = "faf3fd67e908cd840298a6f3523631716d4c8df06d69c9a32415f59eaa56825d"
    msg1   = "e8a6bc590ed71a70e2507ad842a237cf55bbb751abb38fca61c0c83c4b07bd5f"

    cap = CapToken qn [PList $ Vector.fromList (take 7 $ repeat (PList Vector.empty)), PString pubKey]
    qn  = QualifiedName "K" (ModuleName "m" (Just (NamespaceName "free")))

bigK :: Int
bigK = 3

mkSignedListTree ::  Int -> Int -> Int -> Int -> Text -> Text -> PactValue
mkSignedListTree 0 l _ 0 h _ =
  PList $ Vector.replicate l (PString h)
mkSignedListTree 0 l _ 1 _ hx =
  PList $ Vector.replicate l (PObject (Map.singleton (Field "0x") (PString (hx))))
mkSignedListTree 0 l _ 2 h hx =
  PList $ Vector.fromList [
     PList $ Vector.replicate l (PString h)
   , PList $ Vector.replicate l (PObject (Map.singleton (Field "0x") (PString (hx))))
   ]

mkSignedListTree d l m k h hHex =
  PList $ Vector.replicate m (mkSignedListTree (d - 1) l m k h hHex)

-- | Depth fixed here to keep the public API on a 3-tuple (l, m, k).
defaultDepth :: Int
defaultDepth = 3


randomHex :: Int -> IO String
randomHex n = map intToDigit <$> replicateM (2*n) (randomRIO (0,15 :: Int))


-- | Group proof parameters into a single triple (l, m, k) and build the verifier.
--   Depth is fixed to 'defaultDepth'.
signedListVerifierWith :: (Int, Int, Int) -> IO (Verifier ParsedVerifierProof)
signedListVerifierWith (l, m, k) = do
  let depth = 2
  msgLen <- pure 64 --randomRIO (16, 256)
  msgHexLen <- pure 64 --randomRIO (16, 256)
  -- depth <- randomRIO (1, 3)
  -- let depth = 2
  msg0 <- T.pack <$> randomHex (msgLen * (5 + l))
  msgHex0 <- T.pack <$> randomHex (msgHexLen * (5 + l))
  let val = mkSignedListTree depth (k + 3) m 2 msg0 msgHex0
      proof  = ParsedVerifierProof $ PList $ Vector.fromList [ val, PString pubKey, PString sig ]
      cap    = CapToken qn [val, PString pubKey]
  pure $ Verifier (VerifierName "signed_list") proof [SigCapability cap]
  where



    pubKey = "02fd7923740a775c95ce17e9bb7239ff9096689f70db9263a7efb9a9ad08e9fed7"
    sig    = "db96110667579fd876c6b74d8fd848d29d0fb22f114c912202661010a27ef5087b3c9e33fc9af83e1f025e7d180612c7fc0c5f847a61e348dd35309855b29a44"


    
    qn     = QualifiedName "K" (ModuleName "m" (Just (NamespaceName "free")))


--------------------------------------------------------------------------------
-- Refactored builder
--------------------------------------------------------------------------------

-- | Refactored: now accepts any preconstructed verifier.
verifierCmd :: Verifier ParsedVerifierProof -> Chainweb.ChainId -> CmdBuilder
verifierCmd v cid = CmdBuilder
  { _cbSigners      = [mkEd25519Signer' sender00 []]
  , _cbVerifiers    = [v]
  , _cbRPC          = mkExec' "1"
  , _cbNonce        = Nothing
  , _cbChainId      = Chainweb.chainIdToText cid
  , _cbSender       = "sender00"
  , _cbGasLimit     = GasLimit (Gas 10_000_000)
  , _cbGasPrice     = GasPrice 0.000_1
  , _cbTTL          = TTLSeconds 300 -- 5 minutes
  , _cbCreationTime = Nothing
  }
