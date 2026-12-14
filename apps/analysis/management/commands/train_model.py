"""
Train ML model using all available session features
Now supports both unsupervised and supervised models, with validation split.

FIXES IN THIS VERSION (see inline comments marked FIX:)
1. CRITICAL: is_default is no longer set True at creation time. Previously,
   creating the new MLModel record with is_default=True immediately cleared
   is_default on the current ACTIVE model (via MLModel.save()'s override) —
   before the new model had even finished training. If training then failed,
   NO model was left as the active default, silently disabling live
   inference/scoring with no error raised anywhere. Now is_default is only
   flipped to True after training succeeds and the model file is confirmed
   written to disk.
2. features_qs now uses select_related('session') when building supervised
   labels, removing an N+1 query (one extra query per row).
3. Feature vectors are validated for consistent length before being passed
   to np.array(), so a mismatched extractor_version produces a clear error
   instead of a broken/ragged array.
4. Supervised training now checks per-class sample counts (not just total
   count), so you get a clear error instead of an opaque sklearn stratify
   failure when a class has too few examples.
5. Unsupervised validation split now splits X and y together in a single
   train_test_split() call, so features and labels can never end up
   misaligned even if the queryset were evaluated separately.
6. --validate is now a real toggle (previously store_true + default=True
   meant it could never be turned off).
7. confusion_matrix, if returned by the engine, is converted to a plain
   list before printing so output isn't a numpy repr.
"""
import json
import sys
import logging
import numpy as np
from pathlib import Path
from django.core.management.base import BaseCommand
from django.utils import timezone
from django.conf import settings
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

logger = logging.getLogger(__name__)

MIN_TOTAL_SAMPLES = 5
MIN_SAMPLES_PER_CLASS = 2  # FIX 4: minimum needed for a stratified split to even run


class Command(BaseCommand):
    help = 'Train ML anomaly detection or classification model'

    def add_arguments(self, parser):
        # Common
        parser.add_argument(
            '--model-type',
            type=str,
            default='isolation_forest',
            choices=['isolation_forest', 'one_class_svm', 'random_forest', 'gradient_boost'],
            help='Type of model to train (default: isolation_forest)'
        )
        parser.add_argument(
            '--hyperparams',
            type=str,
            default=None,
            help='JSON string of hyperparameters (e.g. \'{"n_estimators":100, "max_depth":5}\')'
        )
        parser.add_argument(
            '--model-name',
            type=str,
            default=None,
            help='Name for the model (auto-generated if not provided)'
        )
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force retrain even if default model exists'
        )
        parser.add_argument(
            '--run-inference',
            action='store_true',
            help='Run inference on all sessions after training'
        )
        parser.add_argument(
            '--status',
            action='store_true',
            help='Show training data status and exit'
        )
        # Unsupervised specific
        parser.add_argument(
            '--contamination',
            type=float,
            default=0.1,
            help='Expected fraction of anomalies (unsupervised only)'
        )
        parser.add_argument(
            '--n-estimators',
            type=int,
            default=100,
            help='Number of trees (Isolation Forest only)'
        )
        # Supervised specific
        parser.add_argument(
            '--test-size',
            type=float,
            default=0.2,
            help='Fraction of data for validation (supervised only)'
        )
        # FIX 6: was action='store_true' with default=True, which meant this
        # could never be turned off from the CLI. BooleanOptionalAction gives
        # you --validate / --no-validate, and actually respects the default.
        parser.add_argument(
            '--validate',
            action=argparse_boolean_optional_action(),
            default=True,
            help='Perform validation split and report metrics (default: True; use --no-validate to disable)'
        )

    def handle(self, *args, **options):
        from apps.analysis.models import SessionFeatures
        from apps.detection.models import MLModel

        self.stdout.write('\n' + '='*60)
        self.stdout.write('WiFi Threat Detection - ML Training')
        self.stdout.write('='*60 + '\n')

        # Show data status
        self._show_data_status()

        if options['status']:
            return

        model_type = options['model_type']
        is_supervised = model_type in ['random_forest', 'gradient_boost']

        # Get labelled data for supervised, all data for unsupervised
        if is_supervised:
            # FIX 2: select_related('session') so pulling each row's label
            # later doesn't cost one extra query per row.
            features_qs = SessionFeatures.objects.filter(
                feature_vector__isnull=False,
                session__label__in=['normal', 'anomaly', 'attack', 'suspicious']
            ).select_related('session')

            total_count = features_qs.count()
            if total_count < MIN_TOTAL_SAMPLES:
                self.stdout.write(self.style.ERROR(
                    f'Not enough labelled sessions! Found {total_count}. '
                    'Please label sessions first (normal, anomaly, attack, suspicious).'
                ))
                return

            # FIX 4: check per-class counts, not just the total. A stratified
            # train/test split (used internally by the supervised engine)
            # needs at least 2 samples of every class present, or sklearn
            # raises an opaque error. Fail here with a clear message instead.
            label_counts = {}
            for f in features_qs:
                label_counts[f.session.label] = label_counts.get(f.session.label, 0) + 1

            thin_classes = {label: n for label, n in label_counts.items() if n < MIN_SAMPLES_PER_CLASS}
            if thin_classes:
                self.stdout.write(self.style.ERROR(
                    'Not enough samples in some classes for a stratified split:\n' +
                    '\n'.join(f'    {label}: {n} sample(s) (need at least {MIN_SAMPLES_PER_CLASS})'
                              for label, n in thin_classes.items()) +
                    '\nLabel more sessions in these classes, or exclude them, before training.'
                ))
                return

            self.stdout.write('\n  Class distribution for this training run:')
            for label, n in sorted(label_counts.items()):
                self.stdout.write(f'    {label}: {n}')
        else:
            features_qs = SessionFeatures.objects.filter(feature_vector__isnull=False)

        features_count = features_qs.count()
        if features_count < MIN_TOTAL_SAMPLES:
            self.stdout.write(self.style.ERROR(
                f'Not enough features! Found {features_count}. Need at least {MIN_TOTAL_SAMPLES}.'
            ))
            return

        # Check if a default model already exists
        default_model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
        if default_model and not options['force']:
            self.stdout.write(self.style.WARNING(
                f'Default model already exists: {default_model.name} v{default_model.version}\n'
                f'Use --force to override.'
            ))
            if options['run_inference']:
                self._run_inference()
            return

        # Parse hyperparameters
        hyperparams = self._parse_hyperparams(options['hyperparams'], model_type)

        # Train model
        model_record, validation_metrics = self._train_model(options, features_qs, hyperparams)

        if not model_record:
            self.stdout.write(self.style.ERROR('\n✗ Training failed!'))
            if default_model:
                self.stdout.write(self.style.WARNING(
                    f'  Your previous default model ({default_model.name} v{default_model.version}) '
                    'is still active — this failed run did not touch it.'
                ))
            return

        # Print validation metrics if available
        if validation_metrics:
            self.stdout.write('\n' + '-'*40)
            self.stdout.write('Validation Results (on held-out data)')
            self.stdout.write('-'*40)
            for key, value in validation_metrics.items():
                if isinstance(value, float):
                    self.stdout.write(f'  {key}: {value:.4f}')
                else:
                    self.stdout.write(f'  {key}: {value}')

        # Run inference if requested
        if options['run_inference']:
            self.stdout.write('\nRunning inference on all sessions...')
            self._run_inference()

        self.stdout.write(self.style.SUCCESS('\n' + '='*60))
        self.stdout.write(self.style.SUCCESS('Training Complete!'))
        self.stdout.write(self.style.SUCCESS('='*60 + '\n'))

    def _show_data_status(self):
        from apps.analysis.models import Session, SessionFeatures

        total_features = SessionFeatures.objects.count()
        valid_features = SessionFeatures.objects.filter(feature_vector__isnull=False).count()

        self.stdout.write('Training Data Status:')
        self.stdout.write(f'  Total features:     {total_features}')
        self.stdout.write(f'  Valid features:     {valid_features}')

        # By label
        normal = Session.objects.filter(
            label='normal',
            features__feature_vector__isnull=False
        ).count()
        attack = Session.objects.filter(
            label__in=['attack', 'anomaly'],
            features__feature_vector__isnull=False
        ).count()
        unknown = Session.objects.filter(
            label='unknown',
            features__feature_vector__isnull=False
        ).count()

        self.stdout.write(f'\n  By label:')
        self.stdout.write(f'    Normal:  {normal}')
        self.stdout.write(f'    Attack/Anomaly:  {attack}')
        self.stdout.write(f'    Unknown: {unknown}')

    def _parse_hyperparams(self, hyperparams_str, model_type):
        default_params = {
            'isolation_forest': {
                'n_estimators': 100,
                'contamination': 0.1,
                'max_samples': 'auto',
                'random_state': 42,
            },
            'one_class_svm': {
                'kernel': 'rbf',
                'nu': 0.1,
                'gamma': 'scale',
            },
            'random_forest': {
                'n_estimators': 100,
                'max_depth': None,
                'min_samples_split': 2,
                'class_weight': 'balanced',
                'random_state': 42,
            },
            'gradient_boost': {
                'n_estimators': 100,
                'max_depth': 3,
                'learning_rate': 0.1,
                'random_state': 42,
            },
        }
        if hyperparams_str:
            try:
                user_params = json.loads(hyperparams_str)
                default_params[model_type].update(user_params)
            except json.JSONDecodeError as e:
                self.stdout.write(self.style.ERROR(f'Invalid JSON hyperparameters: {e}'))
                sys.exit(1)
        return default_params[model_type]

    def _train_model(self, options, features_qs, hyperparams):
        from apps.analysis.ml_engine import AnomalyDetector, SupervisedClassifier
        from apps.detection.models import MLModel
        import os

        # Materialize once, up front, so X and any per-row label lookups
        # below are guaranteed to come from the exact same set of rows in
        # the exact same order (Django caches a QuerySet's results after
        # the first full iteration).
        feature_rows = list(features_qs)

        # FIX 3: validate all feature vectors are the same length before
        # building the array. A silent length mismatch (e.g. from an old
        # extractor_version) would otherwise produce a broken/ragged array
        # and fail later with a confusing numpy/sklearn error.
        vector_lengths = {len(f.feature_vector) for f in feature_rows}
        if len(vector_lengths) > 1:
            self.stdout.write(self.style.ERROR(
                f'Feature vectors have inconsistent lengths: {sorted(vector_lengths)}. '
                'This usually means sessions were processed with different '
                'extractor_version values. Re-run feature extraction so all '
                'vectors match, or filter to a single extractor_version.'
            ))
            return None, None

        X = np.array([f.feature_vector for f in feature_rows])
        feature_names = list(feature_rows[0].feature_names or [])
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        model_type = options['model_type']
        is_supervised = model_type in ['random_forest', 'gradient_boost']

        self.stdout.write(f'\nTraining {model_type} on {X.shape[0]} samples, {X.shape[1]} features')

        # Prepare labels if supervised
        y = None
        if is_supervised:
            # FIX 2: f.session is already loaded via select_related, so this
            # is zero extra queries instead of one per row.
            y = np.array([f.session.label for f in feature_rows])

        if is_supervised:
            # Full X, y passed through; the engine performs its own
            # train_test_split internally using options['test_size'] and
            # returns validation metrics computed on its held-out split.
            X_train = X
            y_train = y
            X_val = None
            val_labels = None
            self.stdout.write(f'  Training samples: {X.shape[0]} (will split internally)')
        else:
            # Unsupervised: manual split for validation
            if options['validate']:
                if all(hasattr(f.session, 'label') for f in feature_rows):
                    y_all = np.array([f.session.label for f in feature_rows])
                    # FIX 5: split X and y together in ONE call so the
                    # validation labels can never end up misaligned with
                    # the validation features, regardless of how the
                    # queryset was evaluated.
                    X_train, X_val, _, y_val = train_test_split(
                        X, y_all, test_size=0.2, random_state=42
                    )
                    val_labels = y_val
                else:
                    X_train, X_val = train_test_split(X, test_size=0.2, random_state=42)
                    val_labels = None
                self.stdout.write(f'  Training samples: {X_train.shape[0]}')
                self.stdout.write(f'  Validation samples: {X_val.shape[0]}')
            else:
                X_train = X
                X_val = None
                val_labels = None

        # Model name and version
        version = timezone.now().strftime('v%Y%m%d_%H%M%S')
        model_name = options['model_name'] or f'{model_type.replace("_", " ").title()} Detector'
        model_filename = f'{model_type}_{version}.pkl'

        # Save path inside MEDIA_ROOT
        media_model_dir = os.path.join(settings.MEDIA_ROOT, 'ml_models')
        os.makedirs(media_model_dir, exist_ok=True)
        model_full_path = os.path.join(media_model_dir, model_filename)
        model_relative_path = os.path.join('ml_models', model_filename)

        # FIX 1 (the critical one): is_default is NOT set here. The record
        # starts as a non-default, in-progress model. Only after training
        # succeeds AND the model file is confirmed written to disk do we
        # flip is_default=True (below). This means a failed training run
        # can never knock your current working model out of production.
        model_record = MLModel.objects.create(
            name=model_name,
            version=version,
            model_type=model_type.upper(),
            description=f'{model_type} trained on {X_train.shape[0]} samples',
            status='TRAINING',
            is_default=False,
            hyperparameters=hyperparams
        )

        validation_metrics = {}

        try:
            if is_supervised:
                classifier = SupervisedClassifier(model_type=model_type)
                classifier.initialize_model(**hyperparams)
                metrics = classifier.fit(
                    X_train, y_train,
                    feature_names=feature_names,
                    test_size=options['test_size']
                )
                detector = classifier

                for key in ['accuracy', 'precision', 'recall', 'f1_score', 'confusion_matrix']:
                    if key in metrics:
                        value = metrics[key]
                        # FIX 7: confusion_matrix commonly comes back as a
                        # numpy array; convert to a plain list so it prints
                        # and (if ever persisted to a JSONField) serializes
                        # cleanly.
                        if key == 'confusion_matrix' and hasattr(value, 'tolist'):
                            value = value.tolist()
                        validation_metrics[key] = value

                if 'validation_samples' in metrics:
                    self.stdout.write(f'  Validation samples (internal): {metrics["validation_samples"]}')

            else:
                detector = AnomalyDetector(model_type=model_type)
                detector.initialize_model(**hyperparams)
                X_train_scaled = detector.scaler.fit_transform(X_train)
                detector.model.fit(X_train_scaled)
                detector.is_fitted = True
                scores_train = detector.model.decision_function(X_train_scaled)
                pred_train = detector.model.predict(X_train_scaled)
                anomaly_count = np.sum(pred_train == -1)
                detector.performance_metrics = {
                    'training_samples': X_train.shape[0],
                    'n_features': X_train.shape[1],
                    'training_anomalies_detected': int(anomaly_count),
                    'training_anomaly_rate': anomaly_count / X_train.shape[0],
                    'score_mean': float(np.mean(scores_train)),
                    'score_std': float(np.std(scores_train)),
                    'score_min': float(np.min(scores_train)),
                    'score_max': float(np.max(scores_train)),
                }

                if X_val is not None:
                    X_val_scaled = detector.scaler.transform(X_val)
                    scores_val = detector.model.decision_function(X_val_scaled)
                    predictions_val = detector.model.predict(X_val_scaled)
                    if val_labels is not None:
                        y_true = np.where(val_labels == 'normal', 1, -1)
                        anomaly_mask_true = (y_true == -1)
                        normal_mask_true = (y_true == 1)
                        anomaly_mask_pred = (predictions_val == -1)
                        normal_mask_pred = (predictions_val == 1)
                        tp = np.sum(anomaly_mask_true & anomaly_mask_pred)
                        fn = np.sum(anomaly_mask_true & normal_mask_pred)
                        fp = np.sum(normal_mask_true & anomaly_mask_pred)
                        tn = np.sum(normal_mask_true & normal_mask_pred)
                        detection_rate = tp / (tp + fn) if (tp + fn) > 0 else 0
                        false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0
                        validation_metrics['detection_rate'] = detection_rate
                        validation_metrics['false_positive_rate'] = false_positive_rate
                        validation_metrics['anomalies_in_val'] = int(np.sum(y_true == -1))
                        validation_metrics['predicted_anomalies'] = int(np.sum(predictions_val == -1))
                    validation_metrics['val_score_mean'] = float(np.mean(scores_val))
                    validation_metrics['val_score_std'] = float(np.std(scores_val))
                    validation_metrics['val_score_min'] = float(np.min(scores_val))
                    validation_metrics['val_score_max'] = float(np.max(scores_val))

            # Save model to disk BEFORE touching is_default at all.
            detector.save_model(model_full_path)

            if not os.path.exists(model_full_path):
                raise FileNotFoundError(f'Model file not created: {model_full_path}')

            file_size = os.path.getsize(model_full_path)
            self.stdout.write(f'  Model file size: {file_size / 1024:.1f} KB')

            # Everything succeeded — NOW it's safe to promote this model.
            model_record.model_file = model_relative_path
            model_record.training_samples = X_train.shape[0]
            model_record.feature_names = feature_names
            model_record.status = 'ACTIVE'
            model_record.training_completed_at = timezone.now()
            model_record.is_default = True  # FIX 1: promoted only here, on confirmed success

            if is_supervised:
                model_record.accuracy = validation_metrics.get('accuracy')
                model_record.precision = validation_metrics.get('precision')
                model_record.recall = validation_metrics.get('recall')
                model_record.f1_score = validation_metrics.get('f1_score')
                self.stdout.write(self.style.SUCCESS(f'\n✓ Supervised model trained!'))
                for k, v in validation_metrics.items():
                    if isinstance(v, float):
                        self.stdout.write(f'  {k}: {v:.3f}')
            else:
                self.stdout.write(self.style.SUCCESS(f'\n✓ Unsupervised model trained!'))
                self.stdout.write(f'  Training anomaly rate: {detector.performance_metrics["training_anomaly_rate"]:.1%}')
                if validation_metrics:
                    self.stdout.write(f'  Validation detection rate: {validation_metrics.get("detection_rate", 0):.1%}')
                    self.stdout.write(f'  Validation false positive rate: {validation_metrics.get("false_positive_rate", 0):.1%}')

            # This save() call, now with is_default=True, is what actually
            # demotes the previous default (via MLModel.save()'s override) —
            # and it only happens here, after a fully successful run.
            model_record.save()

            return model_record, validation_metrics

        except Exception as e:
            self.stdout.write(self.style.ERROR(f'Training failed: {e}'))
            import traceback
            traceback.print_exc()
            # is_default was never set True on this record, so the previous
            # ACTIVE/default model (if any) is untouched by this failure.
            model_record.status = 'FAILED'
            model_record.is_default = False
            model_record.save()
            return None, None

    def _run_inference(self):
        from django.core.management import call_command
        call_command('score_sessions')


def argparse_boolean_optional_action():
    """
    Returns argparse.BooleanOptionalAction on Python 3.9+, which gives you
    --validate / --no-validate that actually respects a default. Falls back
    to 'store_true' on older Pythons (in which case --no-validate won't be
    available — upgrade Python or pass hyperparams/flags accordingly).
    """
    import argparse
    return getattr(argparse, 'BooleanOptionalAction', 'store_true')