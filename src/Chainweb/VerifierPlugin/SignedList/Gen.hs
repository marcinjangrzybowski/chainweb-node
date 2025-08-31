{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE LambdaCase #-}

module Chainweb.VerifierPlugin.SignedList.Gen
  ( MessageGenConfig(..)
  , NodeWeights(..)
  , defaultConfig
  , generateMessageListsIO
  , generateOneIO
  , stripHashedWrappers
  , mkHexObject
  ) where

import Control.Monad (replicateM)
import Data.Maybe (catMaybes)
import Data.Word (Word8)

import qualified Data.Vector as V
import qualified Data.Text as T
import           Data.Text (Text)
import qualified Data.Map as Map
import qualified Data.Text.Encoding as TE

import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16 as B16

import System.Random (StdGen, mkStdGen, newStdGen)
import System.Random.Stateful
  ( StatefulGen, IOGenM, newIOGenM, uniformRM )

import Data.Decimal (Decimal, realFracToDecimal)

-- Pact imports (align with your plugin)
import Pact.Types.PactValue (PactValue(..))
import Pact.Types.Exp       (Literal(..))
import Pact.Types.Term      (ObjectMap(..), objectMapToListWith)

--------------------------------------------------------------------------------
-- Configuration
--------------------------------------------------------------------------------

data NodeWeights = NodeWeights
  { wString :: !Int   -- probability weight for text
  , wDecimal :: !Int  -- probability weight for decimal
  , wHex    :: !Int   -- probability weight for {"0x": "..."}
  , wList   :: !Int   -- probability weight for sublist (ignored at leaf depth)
  } deriving (Show, Eq)

data MessageGenConfig = MessageGenConfig
  { mgCount              :: !Int            -- how many PLlsts to produce
  , mgDepthRange         :: !(Int, Int)     -- min/max depth (inclusive)
  , mgFanoutRange        :: !(Int, Int)     -- min/max children for each list node
  , mgTopLevelLenRange   :: !(Maybe (Int,Int))  -- override for top-level length
  , mgNodeWeights        :: !NodeWeights    -- probabilities for node kinds
  , mgStringLenRange     :: !(Int, Int)     -- length of random strings
  , mgDecimalRange       :: !(Double, Double)   -- numeric range for decimal values
  , mgDecimalPlacesRange :: !(Int, Int)     -- min/max decimal places used
  , mgHexBytesRange      :: !(Int, Int)     -- min/max bytes before hex encoding
  , mgAlphabet           :: !Text           -- alphabet for strings
  , mgSeed               :: !(Maybe Int)    -- reproducible seed (Nothing => fresh)
  } deriving (Show, Eq)

defaultConfig :: MessageGenConfig
defaultConfig = MessageGenConfig
  { mgCount = 10
  , mgDepthRange = (1, 4)
  , mgFanoutRange = (1, 5)
  , mgTopLevelLenRange = Just (3, 9)
  , mgNodeWeights = NodeWeights { wString = 6, wDecimal = 3, wHex = 3, wList = 4 }
  , mgStringLenRange = (3, 24)
  , mgDecimalRange = (-1.0e6, 1.0e6)
  , mgDecimalPlacesRange = (0, 8)
  , mgHexBytesRange = (8, 64)  -- produces 16..128 hex chars
  , mgAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.:/|"
  , mgSeed = Nothing
  }

--------------------------------------------------------------------------------
-- Public API
--------------------------------------------------------------------------------

generateMessageListsIO :: MessageGenConfig -> IO [PactValue]
generateMessageListsIO cfg = do
  gen <- initGen (mgSeed cfg)
  replicateM (mgCount cfg) (genOne cfg gen)

generateOneIO :: MessageGenConfig -> IO PactValue
generateOneIO cfg = do
  gen <- initGen (mgSeed cfg)
  genOne cfg gen

-- Remove {"0x": "..."} wrappers (for capability arg #1).
-- Keeps nested list structure; drops the wrapped hex nodes entirely.
stripHashedWrappers :: PactValue -> PactValue
stripHashedWrappers (PList vec) =
  PList . V.fromList $ catMaybes (map stripOne (V.toList vec))
  where
    stripOne :: PactValue -> Maybe PactValue
    stripOne (PList v) = Just (stripHashedWrappers (PList v))
    stripOne (PObject om) =
      case objectMapToListWith (,) om of
        [("0x", PLiteral (LString _))] -> Nothing
        _                              -> Just (PObject om) -- shouldn't occur in our generator
    stripOne x = Just x
stripHashedWrappers x = x -- top-level should be a list, but be defensive

-- Helper for manual construction of a hex-wrapped leaf.
mkHexObject :: Text -> PactValue
mkHexObject hexTxt = PObject (ObjectMap $ Map.fromList [("0x", PLiteral (LString hexTxt))])

--------------------------------------------------------------------------------
-- Internals
--------------------------------------------------------------------------------

data NodeKind = KString | KDecimal | KHex | KList deriving (Eq, Show)

initGen :: Maybe Int -> IO (IOGenM StdGen)
initGen mseed = do
  sg <- maybe newStdGen (pure . mkStdGen) mseed
  newIOGenM sg

genOne :: StatefulGen g m => MessageGenConfig -> g -> m PactValue
genOne cfg gen = do
  depth <- uniformRM (mgDepthLo, mgDepthHi) gen
  topLen <- case mgTopLevelLenRange cfg of
    Just (lo,hi) -> uniformRM (clamp1 lo, clamp1 hi) gen
    Nothing      -> uniformRM (clamp1 fanLo, clamp1 fanHi) gen
  items <- replicateM topLen (genNode cfg gen depth)
  pure (PList (V.fromList items))
  where
    (mgDepthLo, mgDepthHi) = mgDepthRange cfg
    (fanLo, fanHi)         = mgFanoutRange cfg
    clamp1 x = max 1 x

genNode :: StatefulGen g m => MessageGenConfig -> g -> Int -> m PactValue
genNode cfg gen d
  | d <= 0    = genLeaf cfg gen
  | otherwise = do
      kind <- chooseKind (mgNodeWeights cfg) True gen
      case kind of
        KList -> do
          -- Irregularity: children get depth in [0..d-1]
          childDepth <- uniformRM (0, max 0 (d - 1)) gen
          fanout <- uniformRM (clamp1 fanLo, clamp1 fanHi) gen
          kids <- replicateM fanout (genNode cfg gen childDepth)
          pure (PList (V.fromList kids))
        _     -> genLeafOfKind cfg gen kind
  where
    (fanLo, fanHi) = mgFanoutRange cfg
    clamp1 x = max 1 x

genLeaf :: StatefulGen g m => MessageGenConfig -> g -> m PactValue
genLeaf cfg gen = do
  kind <- chooseKind (mgNodeWeights cfg) False gen
  genLeafOfKind cfg gen kind

genLeafOfKind :: StatefulGen g m => MessageGenConfig -> g -> NodeKind -> m PactValue
genLeafOfKind cfg gen = \case
  KString -> PLiteral . LString  <$> randomText (mgAlphabet cfg) (mgStringLenRange cfg) gen
  KDecimal -> PLiteral . LDecimal <$> randomDecimal (mgDecimalRange cfg) (mgDecimalPlacesRange cfg) gen
  KHex    -> mkHexObject         <$> randomHexText (mgHexBytesRange cfg) gen
  KList   -> do
    -- Guard against a KList choice at leaf depth; produce a singleton list
    -- with a proper leaf to preserve variety without blowing up depth.
    x <- genLeaf cfg gen
    pure (PList (V.fromList [x]))

chooseKind :: StatefulGen g m => NodeWeights -> Bool -> g -> m NodeKind
chooseKind (NodeWeights ws wd wh wl) allowList gen = do
  let cand = if allowList then [(KString,ws),(KDecimal,wd),(KHex,wh),(KList,wl)]
                          else [(KString,ws),(KDecimal,wd),(KHex,wh)]
  weightedChoice cand gen

weightedChoice :: StatefulGen g m => [(a, Int)] -> g -> m a
weightedChoice xs gen = do
  let positive (_,w) = w > 0
      ys  = filter positive xs
      tot = sum (map snd ys)
  if tot <= 0
    then do
      -- returns m Int by virtue of Int bounds
      i <- uniformRM (0, length xs - 1) gen
      pure (fst (xs !! i))
    else do
      -- returns m Int by virtue of Int bounds
      r <- uniformRM (1, tot) gen
      pure (pick r ys)
  where
    pick _ [] = error "weightedChoice: empty candidate set"
    pick n ((a,w):rest)
      | n <= w    = a
      | otherwise = pick (n - w) rest

--------------------------------------------------------------------------------
-- Primitive randoms
--------------------------------------------------------------------------------

randomText :: StatefulGen g m => Text -> (Int,Int) -> g -> m Text
randomText alphabet (lo,hi) gen = do
  len <- uniformRM (max 0 lo, max lo hi) gen
  let chars = T.unpack alphabet
      clen  = length chars
  if clen <= 1
    then pure (T.replicate len alphabet)
    else T.pack <$> replicateM len (pick chars)
  where
    pick cs = do
      i <- uniformRM (0, length cs - 1) gen
      pure (cs !! i)

randomDecimal
  :: StatefulGen g m
  => (Double, Double)   -- ^ numeric range
  -> (Int, Int)         -- ^ decimal places range
  -> g
  -> m Decimal
randomDecimal (lo,hi) (pLo,pHi) gen = do
  -- returns m Double because the bounds are Doubles
  x <- uniformRM (realLo, realHi) gen
  let clamp a b v = max a (min b v)
      pLo' = clamp 0 255 pLo
      pHi' = clamp pLo' 255 pHi
  -- returns m Int because the bounds are Ints
  placesI <- uniformRM (pLo', pHi') gen
  let places :: Word8
      places = fromIntegral placesI
  -- Using Rational keeps this compatible across decimal versions
  pure (realFracToDecimal places (toRational x))
  where
    realLo = min lo hi
    realHi = max lo hi

randomHexText :: StatefulGen g m => (Int,Int) -> g -> m Text
randomHexText (lo,hi) gen = do
  bytesN <- uniformRM (max 0 lo, max lo hi) gen
  bs <- randomBytes bytesN gen
  pure (TE.decodeUtf8 (B16.encode bs))

randomBytes :: StatefulGen g m => Int -> g -> m BS.ByteString
randomBytes n gen = do
  ws <- replicateM n (uniformRM (0 :: Word8, 255 :: Word8) gen)
  pure (BS.pack ws)
