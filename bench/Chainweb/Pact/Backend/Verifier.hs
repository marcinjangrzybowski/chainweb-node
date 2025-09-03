{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE QuantifiedConstraints #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TupleSections #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE RecordWildCards #-}

{-# OPTIONS_GHC -fno-warn-orphans #-}

module Chainweb.Pact.Backend.Verifier
    ( bench
    )
    where

import Chainweb.BlockHeader
import Chainweb.BlockHeaderDB (BlockHeaderDb)
import Chainweb.Graph (singletonChainGraph)
import Chainweb.Logger
import Chainweb.Miner.Pact (noMiner)
import Chainweb.Pact.Backend.Utils (openSQLiteConnection, closeSQLiteConnection, chainwebPragmas)
import Chainweb.Pact.PactService (initialPayloadState, withPactService)
import Chainweb.Pact.PactService.Checkpointer (readFrom, SomeBlockM(..))
import Chainweb.Pact.Types
import Chainweb.Pact5.Transaction
import Chainweb.Pact5.TransactionExec qualified as Pact5
import Chainweb.Pact5.Types qualified as Pact5
import Chainweb.Storage.Table.RocksDB
import Chainweb.Test.Cut.TestBlockDb (TestBlockDb(..), mkTestBlockDbIO)
import Chainweb.Test.Pact5.CmdBuilder qualified as Pact5
import Chainweb.Test.Pact5.VerifierCmdBuilder
import Chainweb.Test.TestVersions
import Chainweb.Utils (T2(..),fromJuste)
import Chainweb.Utils.Bench
import Chainweb.Pact.Backend.Types (SQLiteEnv)
import Chainweb.Version
import Chainweb.WebBlockHeaderDB (getWebBlockHeaderDb)
import Control.Concurrent (ThreadId, forkIO, throwTo)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, readMVar)
import Control.DeepSeq
import Control.Exception (AsyncException(..))
import Control.Lens hiding (only, (.=))
import Control.Monad (void)
import Control.Monad.IO.Class
import Control.Monad.Reader
import Criterion.Main qualified as C
import Data.ByteString (ByteString)
import Data.Functor.Product
import Pact.Core.Command.Types qualified as Pact5
import Pact.Core.Errors qualified as Pact5
import Pact.Core.Evaluate qualified as Pact5
import Pact.Core.Gas.Types qualified as Pact5
import Pact.Core.Persistence qualified as Pact5
import qualified Chainweb.Pact5.Transaction as Pact5
import Pact.Core.SPV qualified as Pact5
import Data.IORef (IORef, newIORef, readIORef, writeIORef, atomicModifyIORef')
import Text.Printf (printf)
import Pact.Core.Verifiers
-- import Pact.Core.PactValue

import qualified Pact.Types.PactValue as Pact4

import Data.Aeson as J (ToJSON(..), (.=), object, encode, decodeStrict)
import Data.Aeson.Types (Pair)
import qualified Data.ByteString.Lazy as BL
import qualified Data.HashMap.Strict as HM
import qualified Data.Text as T
import System.Directory (createDirectoryIfMissing, renameFile) -- add renameFile
import System.FilePath (takeDirectory, (</>))                  -- takeDirectory used below
import GHC.Generics ()                                         -- (not needed if manual ToJSON)

import Chainweb.VerifierPlugin.SignedList

import Pact.Core.StableEncoding (encodeStable)



-- CHANGED: top-level bench now creates the MetaRef once and flushes once
bench :: RocksDb -> C.Benchmark
bench rdb =
  let outDir   = "bench-artifacts/applyCmd5V"
      metaPath = outDir </> "meta.json"
  in C.envWithCleanup initMetaRef (finalizeMeta metaPath) $ \metaRef ->
       C.bgroup applyCmdGroupLabel
         [ C.bgroup paramsGroupLabel
             (applyCmd5VParamBenches rdb outDir metaRef)
         ]

-- cabal bench --benchmark-options='--match pattern Pact5Verifier-params -o bench.html --json bench.json'

data Env = Env
    { sqlite :: !SQLiteEnv
    , testBlockDb :: !TestBlockDb
    , testBlockDbRocksDb :: !RocksDb
    , blockHeaderDb :: !BlockHeaderDb
    , logger :: !GenericLogger
    , pactServiceThreadId :: !ThreadId
    , pactServiceEnv :: !(PactServiceEnv GenericLogger RocksDbTable)
    , bytesInMsg :: !Int
    , nodesCount :: !HashListStats
    }

instance NFData Env where
    rnf !_ = ()


applyCmd5V :: Pact5.Transaction
           -> Pact5.PactBlockM GenericLogger RocksDbTable (Pact5.CommandResult [Pact5.TxLog ByteString] (Pact5.PactError Pact5.Info))
applyCmd5V cmd = do
    lgr <- view (psServiceEnv . psLogger)
    let txCtx = Pact5.TxContext {Pact5._tcParentHeader = ParentHeader (gh pact5Version chain0), Pact5._tcMiner = noMiner}
    
    Pact5.pactTransaction Nothing $ \pactDb -> do
        
        r <- Pact5.applyCmd lgr Nothing pactDb txCtx (TxBlockIdx 0) Pact5.noSPVSupport (Pact5.Gas 1) (view payloadObj <$> cmd)
        case r of
            Left err -> error $ show err
            Right a ->
              case Pact5._crResult a of
                Pact5.PactResultErr err -> error $ show err
                _ -> pure a
{-# noinline applyCmd5V #-}

setupCmd5VParams :: (Int , Int , Int) -> IO (Pact5.Transaction , Pact4.PactValue)
setupCmd5VParams par = 
    liftIO $ do
      prf <- signedListVerifierWith par
      let (ParsedVerifierProof prfVal) = prf ^. verifierProof
      cmd <- Pact5.buildCwCmd pact5Version (verifierCmd prf chain0)
        { Pact5._cbRPC = Pact5.mkExec' "(fold + 0 [1 2 3 4 5])"
        , Pact5._cbGasPrice = Pact5.GasPrice 2
        , Pact5._cbGasLimit = Pact5.GasLimit (Pact5.Gas 5000000)
        -- no caps should be equivalent to the GAS cap
        , Pact5._cbSigners = [Pact5.mkEd25519Signer' Pact5.sender00 []]
        }
      let convertPactValue pv = fromJuste $ J.decodeStrict $ encodeStable pv
      
      pure (cmd , convertPactValue prfVal)
  
chain0 :: ChainId
chain0 = unsafeChainId 0

gh :: ChainwebVersion -> ChainId -> BlockHeader
gh = genesisBlockHeader

pact5Version :: ChainwebVersion
pact5Version = pact5InstantCpmTestVersion singletonChainGraph




--- parame benches

-- | Tag used for filenames and benchmark names.
paramTag :: (Int, Int , Int) -> String
paramTag (i, j , k) = printf "i%02d_j%02d_k%02d" i j k


-- | All parameters we want to run for now.
applyCmd5VParams :: [(Int, Int , Int)]
applyCmd5VParams =
  -- let reps = 3
  -- in
    [(i, j , k) | i <- [2..6], j <- [1..3], k <- [1..3]]

-- | Like 'benchApplyCmd', but captures the result for a single parameter and
-- writes it to disk *after* the benchmark run (not measured).
benchApplyCmdParam 
  :: NFData a => ChainwebVersion
  -> RocksDb
  -> FilePath                   -- ^ output directory
   -> MetaRef                  -- ^ aggregate metadata sink
  -> (Int,Int,Int)                  -- ^ parameter
  -> ((Int,Int,Int) -> IO (a , Pact4.PactValue))
  -> ( a
     -> Pact5.PactBlockM GenericLogger RocksDbTable
          (Pact5.CommandResult [Pact5.TxLog ByteString] (Pact5.PactError Pact5.Info))
     )
  -> C.Benchmarkable
benchApplyCmdParam ver rdb outDir metaRef p@(i,j,k) pSetup mkAct =
  let
    setupEnv _ = do
      sql <- openSQLiteConnection "" chainwebPragmas
      T2 tdb tdbRdb <- mkTestBlockDbIO ver rdb
      bhdb <- getWebBlockHeaderDb (_bdbWebBlockHeaderDb tdb) chain0
      lgr <- testLogger

      psEnvVar <- newEmptyMVar
      tid <- forkIO $ void $ withPactService ver chain0 lgr Nothing bhdb (_bdbPayloadDb tdb) sql testPactServiceConfig $ do
        initialPayloadState ver chain0
        psEnv <- ask
        liftIO $ putMVar psEnvVar psEnv
      psEnv <- readMVar psEnvVar

      resRef <- newIORef Nothing
      (pEnv , prfVal) <- pSetup p

      (bts , nc) <- case parseHashList prfVal of
                  Left e -> error $ T.unpack e
                  Right hl ->
                     case (hashListByteLen hl , hashListStats hl) of
                       (Left e , _) -> error $ T.unpack e
                       (_ , Left e) -> error $ T.unpack e
                       (Right z , Right zz) -> pure (z  , zz)
      
      pure ((pEnv , Env
               { sqlite = sql
               , testBlockDb = tdb
               , testBlockDbRocksDb = tdbRdb
               , blockHeaderDb = bhdb
               , logger = lgr
               , pactServiceThreadId = tid
               , pactServiceEnv = psEnv
               , bytesInMsg = bts
               , nodesCount = nc
               })
           , resRef
           )

    cleanupEnv _ ((_ , env), resRef) = do
      -- Write the last result to disk (outside measured region)
      mres <- readIORef resRef
      createDirectoryIfMissing True outDir
      case mres of
        Nothing   -> pure ()
        Just res  -> do
          let fp = outDir </> ("applyCmd5V_" <> paramTag p <> ".txt")
          -- Plain 'show' for now; swap for JSON if you prefer later.
          writeFile fp (show res)

      -- update in-memory meta (no file parse/write)
      let rn = reportFullName p
      updateMetaRef metaRef rn BenchMeta{ iParam=i, jParam=j, kParam=k
                                         , bytesParam=(bytesInMsg env), tagParam = paramTag p
                                         , nodesStats=(nodesCount env)}
  
      -- Normal cleanup
      closeSQLiteConnection env.sqlite
      throwTo env.pactServiceThreadId ThreadKilled
      deleteNamespaceRocksDb env.testBlockDbRocksDb
  in
  C.perBatchEnvWithCleanup setupEnv cleanupEnv $ \ ~((pEnv , env), resRef) -> do
    T2 result _finalPactState <-
      runPactServiceM (PactServiceState mempty) env.pactServiceEnv $
        throwIfNoHistory =<<
          readFrom (Just $ ParentHeader (gh ver chain0))
                   (SomeBlockM $ Pair (error "Pact4 path not used") (mkAct pEnv))
    -- Save for writing during cleanup (not timed)
    writeIORef resRef (Just result)
    pure (NoopNFData result)

-- | Build a Criterion subgroup with one benchmark per parameter value.
-- CHANGED: thread MetaRef through the builders
applyCmd5VParamBenches :: RocksDb -> FilePath -> MetaRef -> [C.Benchmark]
applyCmd5VParamBenches rdb outDir metaRef =
  [ C.bench (paramTag p)
      (benchApplyCmdParam pact5Version rdb outDir metaRef p setupCmd5VParams applyCmd5V)
  | p <- applyCmd5VParams
  ]

-- Keep your existing labels but make them constants (used to form reportName)
applyCmdGroupLabel, paramsGroupLabel :: String
applyCmdGroupLabel = "applyCmd"
paramsGroupLabel   = "Pact5Verifier-params"

reportFullName :: (Int,Int,Int) -> String
reportFullName p = applyCmdGroupLabel <> "/" <> paramsGroupLabel <> "/" <> paramTag p

-- NEW: sidecar metadata kept in-memory and flushed once
data BenchMeta = BenchMeta
  { iParam   :: !Int
  , jParam   :: !Int
  , kParam   :: !Int
  , bytesParam :: !Int
  , tagParam :: !String
  , nodesStats :: !HashListStats
  }

instance ToJSON BenchMeta where
  toJSON (BenchMeta _ _ _ _ _ nc) = object $
    (
     -- [ "bytes" .= b]
     -- ++
     jsonFileds nc)

newtype MetaRef = MetaRef (IORef (HM.HashMap T.Text BenchMeta))
instance NFData MetaRef where rnf (MetaRef r) = r `seq` ()   -- cheap, just to satisfy env

initMetaRef :: IO MetaRef
initMetaRef = MetaRef <$> newIORef HM.empty

updateMetaRef :: MetaRef -> String -> BenchMeta -> IO ()
updateMetaRef (MetaRef ref) key meta =
  atomicModifyIORef' ref (\m -> (HM.insert (T.pack key) meta m, ()))

finalizeMeta :: FilePath -> MetaRef -> IO ()
finalizeMeta metaPath (MetaRef ref) = do
  m <- readIORef ref
  createDirectoryIfMissing True (takeDirectory metaPath)
  let tmp = metaPath <> ".tmp"
  BL.writeFile tmp (encode m)
  renameFile tmp metaPath

jsonFileds :: HashListStats -> [Pair]
jsonFileds HashListStats{..} = 
    [
      "strings"          .= nStrings
    , "decimals"         .= nDecimals
    , "hashHexes"        .= nHashHexes
    , "lists"            .= nLists
    -- , "topHash"          .= nTopHash
    -- , "totalNodes"       .= nTotalNodes
    , "bytesStrings"     .= bytesStrings
    , "bytesDecimals"    .= bytesDecimals
    , "bytesHashHexes"   .= bytesHashHexes
    , "modeled"   .= (158*bytesHashHexes+78*bytesStrings)
    , "modeled-ns"   .= ((15.8*(fromIntegral bytesHashHexes)+7.8*(fromIntegral bytesStrings)) :: Float)
    , "modeled-gas"   .= (((15.8*(fromIntegral bytesHashHexes)+7.8*(fromIntegral bytesStrings))/2500) :: Float)
    -- , "bytesTopHash"     .= bytesTopHash
    -- , "bytesHashedTotal" .= bytesHashedTotal
    ]
