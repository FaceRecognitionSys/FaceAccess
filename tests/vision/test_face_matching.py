"""Focused Step 57.2 synthetic embedding, custody and matching checks."""

import base64
import math
import os
import struct
import unittest
from dataclasses import replace
from itertools import permutations
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import Pipe
from pathlib import Path
from threading import Event
from uuid import uuid4

from backend.face_alignment import AlignmentResult, FaceAlignment, FaceOutcome
from backend.face_matching import MatchOutcome, TemplateCandidate, _rank, encode_embedding, match_templates

import cv2
import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.activation_runtime import PrivateClient
from backend.biometric_custody import biometric_key_provider, synthetic_vector, template_aad
from synthetic_faces import portrait


def scored_template(subject_id, cosine, *, tenant_id=1):
    vector = np.zeros(128, dtype=np.float32)
    vector[:2] = (cosine, math.sqrt(1.0 - cosine**2))
    return TemplateCandidate(tenant_id, subject_id, encode_embedding(vector))


class MatchingTests(unittest.TestCase):
    def test_candidate_order_and_invalid_positions(self):
        query = scored_template(1, 1).payload
        best = replace(scored_template(1, .9), template_id=11)
        sibling = replace(scored_template(1, .88), template_id=12)
        other = replace(scored_template(2, .65), template_id=13)

        def check(group, outcome, subject=None, template=None):
            result = match_templates(1, query, group)
            self.assertEqual((result.outcome, result.subject_id, result.template_id),
                             (outcome, subject, template))

        for group in permutations((best, sibling, other)):
            check(group, MatchOutcome.MATCH, 1, 11)
            tied = [replace(t, payload=best.payload) if t.subject_id == 2 else t for t in group]
            check(tied, MatchOutcome.AMBIGUOUS)
            same = [replace(t, payload=best.payload) if t.subject_id == 1 else t for t in group]
            check(same, MatchOutcome.MATCH, 1, next(t.template_id for t in same if t.subject_id == 1))
        for position in range(3):
            group = [best, other]
            group.insert(position, replace(sibling, payload=b""))
            check(group, MatchOutcome.INVALID_INPUT)

    def test_float32_shape_finiteness_and_normalization(self):
        for value in (np.finfo(np.float32).max, np.finfo(np.float32).tiny):
            payload = encode_embedding(np.full((1, 128), value, np.float32))
            self.assertEqual(len(payload), 512)
            self.assertAlmostEqual(math.hypot(*struct.unpack("<128f", payload)), 1.0, places=6)
        invalid = (
            np.zeros(128, np.float32), np.ones(127, np.float32), np.ones((2, 64), np.float32),
            np.ones(128, np.float64), np.full(128, np.nan, np.float32), np.full(128, np.inf, np.float32),
        )
        for vector in invalid:
            with self.assertRaises(ValueError):
                encode_embedding(vector)

    def test_threshold_and_margin_at_adjacent_float_boundaries(self):
        threshold = 0.363
        self.assertIs(_rank({5: (math.nextafter(threshold, 0.0), 10)}).outcome, MatchOutcome.UNKNOWN)
        self.assertIs(_rank({5: (threshold, 10)}).outcome, MatchOutcome.MATCH)
        self.assertIs(_rank({5: (math.nextafter(threshold, 1.0), 10)}).outcome, MatchOutcome.MATCH)
        self.assertIs(_rank({5: (math.nextafter(0.5, 0.0), 10), 8: (0.45, 11)}).outcome, MatchOutcome.AMBIGUOUS)
        self.assertIs(_rank({5: (0.50, 10), 8: (0.45, 11)}).outcome, MatchOutcome.MATCH)
        self.assertIs(_rank({5: (math.nextafter(0.5, 1.0), 10), 8: (0.45, 11)}).outcome, MatchOutcome.MATCH)
        self.assertIs(_rank({5: (0.90, 10), 8: (0.90, 11)}).outcome, MatchOutcome.AMBIGUOUS)

    def test_duplicate_subjects_rank_by_best_template(self):
        query = synthetic_vector("basis-0")
        inputs = [scored_template(17, .95), scored_template(17, .94),
                  scored_template(29, .80), scored_template(17, .45)]
        result = match_templates(1, query, inputs)
        self.assertIs(result.outcome, MatchOutcome.MATCH)
        self.assertEqual(result.subject_id, 17)
        self.assertNotIn("17", repr(result))
        ambiguous = match_templates(1, query, inputs + [scored_template(29, .93)])
        self.assertIs(ambiguous.outcome, MatchOutcome.AMBIGUOUS)
        self.assertIsNone(ambiguous.subject_id)
        self.assertIs(match_templates(1, query, (scored_template(17, .2),)).outcome, MatchOutcome.UNKNOWN)

    def test_empty_and_maximum_candidate_sets(self):
        query = synthetic_vector("basis-0")
        self.assertIs(match_templates(1, query, ()).outcome, MatchOutcome.UNKNOWN)
        single = scored_template(17, .90)
        self.assertIs(match_templates(1, query, [single] * 1000).outcome, MatchOutcome.MATCH)
        self.assertIs(match_templates(1, query, [single] * 1001).outcome, MatchOutcome.INVALID_INPUT)

    def test_rejects_whole_incompatible_or_mixed_candidate_set(self):
        query = synthetic_vector("basis-0")
        valid = scored_template(17, .95)
        invalid = (
            TemplateCandidate(2, 8, query), TemplateCandidate(True, 8, query),
            TemplateCandidate(1, False, query), TemplateCandidate(1, 0, query),
            TemplateCandidate(1, 8, query, model_name="Other"),
            TemplateCandidate(1, 8, query, model_version="2022sep"),
            TemplateCandidate(1, 8, query, dimension=127),
            TemplateCandidate(1, 8, query, dimension=128.0),
            TemplateCandidate(1, 8, query[:-1]), TemplateCandidate(1, 8, bytes(512)),
            TemplateCandidate(1, 8, struct.pack("<128f", *([1] * 128))),
            TemplateCandidate(1, 8, struct.pack("<128f", math.nan, *([0] * 127))),
        )
        for candidate in invalid:
            result = match_templates(1, query, (valid, candidate))
            self.assertIs(result.outcome, MatchOutcome.INVALID_INPUT)
            self.assertIsNone(result.subject_id)
        self.assertIs(match_templates(True, query, (valid,)).outcome, MatchOutcome.INVALID_INPUT)
        self.assertIs(match_templates(1, bytes(512), ()).outcome, MatchOutcome.INVALID_INPUT)


class InferenceTests(unittest.TestCase):
    def setUp(self):
        self.crop = AlignmentResult(FaceOutcome.ALIGNED, np.zeros((112, 112, 3), np.uint8))

    def test_extract_rejects_invalid_crop_and_native_output(self):
        class BadNativeFeature:
            def feature(self, crop):
                return np.full((1, 128), np.nan, np.float32)

        worker = FaceAlignment(None, BadNativeFeature())
        self.assertIs(worker.embed(AlignmentResult(FaceOutcome.NO_FACE)).outcome, FaceOutcome.NO_FACE)
        self.assertIs(worker.embed(AlignmentResult(FaceOutcome.ALIGNED)).outcome, FaceOutcome.INVALID_INPUT)
        self.assertIs(worker.embed(AlignmentResult(FaceOutcome.ALIGNED, np.zeros((111, 112, 3), np.uint8))).outcome,
                      FaceOutcome.INVALID_INPUT)
        self.assertIs(worker.embed(self.crop).outcome, FaceOutcome.UNAVAILABLE)
        self.assertIsNone(worker.embed(self.crop).payload)
        self.assertIs(FaceAlignment(None, None).embed(self.crop).outcome, FaceOutcome.UNAVAILABLE)

    def test_extraction_shares_nonblocking_slot_with_detection(self):
        entered, release = Event(), Event()

        class HeldFeature:
            def feature(self, crop):
                entered.set()
                if not release.wait(timeout=5):
                    raise AssertionError("Held feature extraction was not released")
                return np.ones((1, 128), np.float32)

        class FixtureDetector:
            def detect(self, frame):
                return 1, None

        worker = FaceAlignment(FixtureDetector(), HeldFeature())
        scene = portrait()
        with ThreadPoolExecutor(max_workers=2) as tasks:
            extraction = tasks.submit(worker.embed, self.crop)
            try:
                self.assertTrue(entered.wait(timeout=2))
                detection = tasks.submit(worker.align_frame, scene)
                self.assertIs(detection.result(timeout=1).outcome, FaceOutcome.UNAVAILABLE)
            finally:
                release.set()
            self.assertIs(extraction.result(timeout=2).outcome, FaceOutcome.EMBEDDED)
        self.assertIs(worker.align_frame(scene).outcome, FaceOutcome.NO_FACE)


class PinnedSFaceTests(unittest.TestCase):
    def test_complete_cpu_pipeline_reports_isolated_outcomes(self):
        worker = FaceAlignment.from_directory(Path(os.environ["FACEACCESS_VISION_MODELS"]))
        scene = portrait()
        extracted = worker.embed(worker.align_frame(scene))
        self.assertIs(extracted.outcome, FaceOutcome.EMBEDDED)
        payload = extracted.payload
        stored = (TemplateCandidate(1, 17, payload),)
        self.assertIs(match_templates(1, payload, stored).outcome, MatchOutcome.MATCH)
        self.assertIs(match_templates(1, payload, stored + (TemplateCandidate(1, 29, payload),)).outcome,
                      MatchOutcome.AMBIGUOUS)
        self.assertIs(match_templates(1, payload, stored + (TemplateCandidate(2, 29, payload),)).outcome,
                      MatchOutcome.INVALID_INPUT)

        distinct = np.zeros(128, dtype=np.float32)
        distinct[np.abs(np.frombuffer(payload, dtype="<f4")).argmin()] = 1.0
        self.assertIs(match_templates(1, payload, (TemplateCandidate(1, 29, encode_embedding(distinct)),)).outcome,
                      MatchOutcome.UNKNOWN)

        blurred = cv2.GaussianBlur(scene, (0, 0), sigmaX=3.0)
        paired = np.concatenate((scene, scene[:, ::-1]), axis=1)
        cases = (
            (worker.align_frame(blurred), FaceOutcome.POOR_QUALITY),
            (worker.align_frame(paired), FaceOutcome.MULTIPLE_FACES),
            (worker.align_frame(np.full_like(scene, 140)), FaceOutcome.NO_FACE),
            (worker.align_png(b"not a PNG"), FaceOutcome.INVALID_INPUT),
        )
        for alignment, expected in cases:
            result = worker.embed(alignment)
            self.assertIs(result.outcome, expected)
            self.assertIsNone(result.payload)

    def test_actual_sface_embedding_and_step52_envelope_compatibility(self):
        worker = FaceAlignment.from_directory(Path(os.environ["FACEACCESS_VISION_MODELS"]))
        synthetic_scene = portrait()
        source = worker.embed(worker.align_frame(synthetic_scene))
        self.assertIs(source.outcome, FaceOutcome.EMBEDDED)
        self.assertEqual(len(source.payload), 512)
        self.assertAlmostEqual(math.hypot(*struct.unpack("<128f", source.payload)), 1.0, places=6)
        self.assertNotIn("payload", repr(source))

        ok, encoded = cv2.imencode(".png", synthetic_scene)
        self.assertTrue(ok)
        repeat = worker.embed(worker.align_png(encoded.tobytes()))
        self.assertIs(repeat.outcome, FaceOutcome.EMBEDDED)

        org, user, consent, binding, ref = 1, 17, 4, str(uuid4()), "vision-fixture"
        cipher_key = AESGCM.generate_key(bit_length=256)
        cipher = AESGCM(cipher_key)
        aad = template_aad(org, user, consent, binding, ref)

        receiver, provider = Pipe()
        with ThreadPoolExecutor(max_workers=1) as tasks:
            running = tasks.submit(biometric_key_provider, provider, cipher_key, ref)
            with receiver:
                existing = PrivateClient(receiver).call(
                    "seal", org=org, user=user, consent=consent, binding=binding, fixture="basis-0",
                )
            running.result(timeout=3)
        self.assertEqual(existing["key_ref"], ref)
        sealed_fixture = base64.b64decode(existing["envelope"], validate=True)
        self.assertEqual(len(sealed_fixture), 540)
        fixture_payload = cipher.decrypt(sealed_fixture[:12], sealed_fixture[12:], aad)
        self.assertTrue(fixture_payload == synthetic_vector("basis-0"))
        self.assertIs(match_templates(org, fixture_payload, (TemplateCandidate(org, user, fixture_payload),)).outcome,
                      MatchOutcome.MATCH)

        real_output_binding = str(uuid4())
        real_output_aad = template_aad(org, user, consent, real_output_binding, ref)
        nonce = os.urandom(12)
        sealed = nonce + cipher.encrypt(nonce, source.payload, real_output_aad)
        self.assertEqual(len(sealed), 540)
        plaintext = cipher.decrypt(sealed[:12], sealed[12:], real_output_aad)
        self.assertTrue(plaintext == source.payload)
        verified = match_templates(org, repeat.payload, (TemplateCandidate(org, user, plaintext),))
        self.assertEqual((verified.outcome, verified.subject_id), (MatchOutcome.MATCH, user))
        with self.assertRaises(InvalidTag):
            cipher.decrypt(sealed[:12], sealed[12:], template_aad(2, user, consent, real_output_binding, ref))
