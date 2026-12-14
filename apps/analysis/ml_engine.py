"""
Machine Learning engine for anomaly detection
Implements FR-10, FR-11, FR-12
"""
import logging
import time
import joblib
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Union
from sklearn.ensemble import IsolationForest, RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import RobustScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score
)
from django.conf import settings

logger = logging.getLogger(__name__)


class MLEngineError(Exception):
    pass


class AnomalyDetector:
    """
    Anomaly detection engine for WiFi threat detection
    Supports Isolation Forest (default) and One-Class SVM.
    Implements FR-10: Handle limited labels with unsupervised methods.
    """

    def __init__(self, model_type: str = 'isolation_forest'):
        self.model_type = model_type
        self.model = None
        self.scaler = None
        self.feature_names = None
        self.is_fitted = False
        self.model_version = None
        self.performance_metrics = {}

    def initialize_model(self, **kwargs) -> None:
        if self.model_type == 'isolation_forest':
            self.model = IsolationForest(
                n_estimators=kwargs.get('n_estimators', 100),
                max_samples=kwargs.get('max_samples', 'auto'),
                contamination=kwargs.get('contamination', 0.1),
                max_features=kwargs.get('max_features', 1.0),
                bootstrap=kwargs.get('bootstrap', False),
                n_jobs=kwargs.get('n_jobs', -1),
                random_state=kwargs.get('random_state', 42),
            )
        elif self.model_type == 'one_class_svm':
            self.model = OneClassSVM(
                kernel=kwargs.get('kernel', 'rbf'),
                gamma=kwargs.get('gamma', 'scale'),
                nu=kwargs.get('nu', 0.1),
                cache_size=kwargs.get('cache_size', 500),
            )
        else:
            raise MLEngineError(f"Unknown model type: {self.model_type}")

        self.scaler = RobustScaler()
        logger.info(f"Initialized {self.model_type} model")

    def fit(
        self,
        X: np.ndarray,
        feature_names: List[str] = None,
        validate: bool = True
    ) -> Dict[str, Any]:
        logger.info(f"Training {self.model_type} on {X.shape[0]} samples, {X.shape[1]} features")
        start_time = time.time()
        if self.model is None:
            self.initialize_model()

        self.feature_names = feature_names
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self.is_fitted = True
        training_time = time.time() - start_time

        scores = self.model.decision_function(X_scaled)
        predictions = self.model.predict(X_scaled)
        anomaly_count = int(np.sum(predictions == -1))

        metrics = {
            'training_samples': X.shape[0],
            'n_features': X.shape[1],
            'training_time_seconds': round(training_time, 3),
            'model_type': self.model_type,
            'training_anomalies_detected': anomaly_count,
            'training_anomaly_rate': round(anomaly_count / X.shape[0], 4),
            'score_mean': round(float(np.mean(scores)), 4),
            'score_std': round(float(np.std(scores)), 4),
            'score_min': round(float(np.min(scores)), 4),
            'score_max': round(float(np.max(scores)), 4),
        }
        self.performance_metrics = metrics
        logger.info(f"Training complete: {metrics}")
        return metrics

    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        if not self.is_fitted:
            raise MLEngineError("Model not fitted")
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X)
        predictions = self.model.predict(X_scaled)
        scores = self.model.decision_function(X_scaled)
        return predictions, scores

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """
        Convert decision function to anomaly probability (0-1).
        Higher value = more anomalous.
        """
        if not self.is_fitted:
            raise MLEngineError("Model not fitted")
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X)
        scores = self.model.decision_function(X_scaled)  # higher = more normal

        min_score = self.performance_metrics.get('score_min', -1.0)
        max_score = self.performance_metrics.get('score_max', 1.0)
        range_score = max_score - min_score + 1e-10
        proba = 1 - (scores - min_score) / range_score
        return np.clip(proba, 0.0, 1.0)

    def save_model(self, path: Union[str, Path]) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'model_type': self.model_type,
            'is_fitted': self.is_fitted,
            'performance_metrics': self.performance_metrics,
            'version': self.model_version,
        }, path)
        logger.info(f"Model saved to {path}")

    def load_model(self, path: Union[str, Path]) -> None:
        path = Path(path)
        if not path.exists():
            raise MLEngineError(f"Model file not found: {path}")
        data = joblib.load(path)
        self.model = data['model']
        self.scaler = data['scaler']
        self.feature_names = data.get('feature_names')
        self.model_type = data.get('model_type', 'isolation_forest')
        self.is_fitted = data.get('is_fitted', True)
        self.performance_metrics = data.get('performance_metrics', {})
        self.model_version = data.get('version')
        logger.info(f"Model loaded from {path}")


class SupervisedClassifier:
    """
    Supervised classifier for labeled threat detection
    Used when labeled data (attacks) is available.
    """

    def __init__(self, model_type: str = 'random_forest'):
        self.model_type = model_type
        self.model = None
        self.scaler = None
        self.classes = None
        self.feature_names = None
        self.is_fitted = False
        self.performance_metrics = {}

    def initialize_model(self, **kwargs) -> None:
        if self.model_type == 'random_forest':
            self.model = RandomForestClassifier(
                n_estimators=kwargs.get('n_estimators', 100),
                max_depth=kwargs.get('max_depth', None),
                min_samples_split=kwargs.get('min_samples_split', 2),
                min_samples_leaf=kwargs.get('min_samples_leaf', 1),
                max_features=kwargs.get('max_features', 'sqrt'),
                n_jobs=kwargs.get('n_jobs', 1),   # avoid multiprocessing warnings
                random_state=kwargs.get('random_state', 42),
                class_weight=kwargs.get('class_weight', 'balanced'),
            )
        elif self.model_type == 'gradient_boost':
            self.model = GradientBoostingClassifier(
                n_estimators=kwargs.get('n_estimators', 100),
                max_depth=kwargs.get('max_depth', 3),
                learning_rate=kwargs.get('learning_rate', 0.1),
                random_state=kwargs.get('random_state', 42),
            )
        else:
            raise MLEngineError(f"Unknown model type: {self.model_type}")
        self.scaler = RobustScaler()

    def fit(
        self,
        X: np.ndarray,
        y: np.ndarray,
        feature_names: List[str] = None,
        test_size: float = 0.2
    ) -> Dict[str, Any]:
        logger.info(f"Training classifier with {X.shape[0]} samples")
        start_time = time.time()
        if self.model is None:
            self.initialize_model()
        self.feature_names = feature_names
        self.classes = np.unique(y)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        X_train, X_val, y_train, y_val = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)
        self.model.fit(X_train_scaled, y_train)
        self.is_fitted = True

        y_pred = self.model.predict(X_val_scaled)
        y_proba = self.model.predict_proba(X_val_scaled)
        training_time = time.time() - start_time

        metrics = {
            'training_samples': len(X_train),
            'validation_samples': len(X_val),
            'n_features': X.shape[1],
            'n_classes': len(self.classes),
            'training_time_seconds': round(training_time, 3),
            'accuracy': round(accuracy_score(y_val, y_pred), 4),
            'precision': round(precision_score(y_val, y_pred, average='weighted', zero_division=0), 4),
            'recall': round(recall_score(y_val, y_pred, average='weighted', zero_division=0), 4),
            'f1_score': round(f1_score(y_val, y_pred, average='weighted', zero_division=0), 4),
        }
        if len(self.classes) == 2:
            metrics['auc_roc'] = round(roc_auc_score(y_val, y_proba[:, 1]), 4)

        if hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
            idx = np.argsort(importances)[::-1][:10]
            metrics['top_features'] = [
                {'name': feature_names[i] if feature_names else f'feature_{i}',
                 'importance': round(importances[i], 4)}
                for i in idx
            ]
        self.performance_metrics = metrics
        logger.info(f"Classifier training complete: accuracy={metrics['accuracy']}")
        return metrics

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly probability (higher = more anomalous) for binary classification."""
        if not self.is_fitted:
            raise MLEngineError("Model not fitted")
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X)
        proba = self.model.predict_proba(X_scaled)
        if 'normal' in self.classes:
            normal_idx = list(self.classes).index('normal')
            return 1 - proba[:, normal_idx]
        elif proba.shape[1] == 2:
            return proba[:, 1]
        else:
            return np.max(proba, axis=1)

    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        if not self.is_fitted:
            raise MLEngineError("Model not fitted")
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X)
        predictions = self.model.predict(X_scaled)
        probabilities = self.model.predict_proba(X_scaled)
        return predictions, probabilities

    def save_model(self, path: Union[str, Path]) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'classes': self.classes,
            'model_type': self.model_type,
            'is_fitted': self.is_fitted,
            'performance_metrics': self.performance_metrics,
        }, path)

    def load_model(self, path: Union[str, Path]) -> None:
        data = joblib.load(path)
        self.model = data['model']
        self.scaler = data['scaler']
        self.feature_names = data.get('feature_names')
        self.classes = data.get('classes')
        self.model_type = data.get('model_type', 'random_forest')
        self.is_fitted = data.get('is_fitted', True)
        self.performance_metrics = data.get('performance_metrics', {})


class MLModelManager:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.models: Dict[str, Union[AnomalyDetector, SupervisedClassifier]] = {}
        self.default_model_id: Optional[str] = None
        self._initialized = True

    def load_model(self, model_id: str, model_path: Union[str, Path], model_class: str = None) -> None:
        if model_class is None:
            # Auto-detect
            temp = joblib.load(model_path)
            if 'classes' in temp and temp['classes'] is not None:
                model = SupervisedClassifier()
            else:
                model = AnomalyDetector()
        elif model_class == 'anomaly':
            model = AnomalyDetector()
        else:
            model = SupervisedClassifier()
        model.load_model(model_path)
        self.models[model_id] = model
        if self.default_model_id is None:
            self.default_model_id = model_id
        logger.info(f"Loaded model: {model_id}")

    def get_model(self, model_id: str = None) -> Union[AnomalyDetector, SupervisedClassifier]:
        model_id = model_id or self.default_model_id
        if model_id not in self.models:
            raise MLEngineError(f"Model not loaded: {model_id}")
        return self.models[model_id]

    def set_default(self, model_id: str) -> None:
        if model_id not in self.models:
            raise MLEngineError(f"Model not loaded: {model_id}")
        self.default_model_id = model_id

    def predict(self, X: np.ndarray, model_id: str = None) -> Tuple[np.ndarray, np.ndarray]:
        model = self.get_model(model_id)
        return model.predict(X)

    def is_loaded(self, model_id: str) -> bool:
        return model_id in self.models

    def unload_model(self, model_id: str) -> None:
        if model_id in self.models:
            del self.models[model_id]
            if self.default_model_id == model_id:
                self.default_model_id = next(iter(self.models), None)