"""
Automated processing pipeline for WiFi Threat Detection
Every uploaded conn.log triggers the complete analysis chain automatically
"""
import logging
from celery import shared_task, chain
from django.utils import timezone
from datetime import timedelta
from django.db import transaction
from apps.analysis.ml_engine import AnomalyDetector, SupervisedClassifier
from apps.detection.models import Alert

logger = logging.getLogger(__name__)


@shared_task(
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    name='apps.collector.tasks.process_log_file'
)
def process_log_file(self, log_file_id: str):
    """
    STEP 1: Parse uploaded log file based on its type (conn, dns, http, etc.)
    and create corresponding records. For conn.log, also trigger session aggregation.
    For notice.log, also trigger alert creation.
    """
    from apps.collector.models import (
        RawLogFile, ConnectionRecord, DNSRecord, HTTPRecord, SSLRecord,
        NoticeRecord, WeirdRecord, DHCPRecord, RADIUSRecord
    )
    from apps.collector.parsers import get_parser

    try:
        log_file = RawLogFile.objects.get(id=log_file_id)
    except RawLogFile.DoesNotExist:
        logger.error(f"Log file not found: {log_file_id}")
        return {'status': 'error', 'message': 'Log file not found'}

    logger.info(f"[STEP 1] Processing log file: {log_file.file_name}")

    # Update status
    log_file.status = RawLogFile.Status.PROCESSING
    log_file.processing_started_at = timezone.now()
    log_file.save(update_fields=['status', 'processing_started_at', 'updated_at'])

    try:
        source_type = log_file.metadata.get('source_type', 'ZEEK')
        parser = get_parser(source_type, file_name=log_file.file_name)

        records_created = 0
        batch_size = 500
        batches = {
            'connection': [],
            'dns': [],
            'http': [],
            'ssl': [],
            'notice': [],
            'weird': [],
            'dhcp': [],
            'radius': [],
        }

        def flush_batch(model, batch_list):
            if not batch_list:
                return 0
            with transaction.atomic():
                model.objects.bulk_create(batch_list, ignore_conflicts=True)
            count = len(batch_list)
            batch_list.clear()
            return count

        for record in parser.parse_file(log_file.file_path.path):
            if 'qtype' in record:
                batches['dns'].append(DNSRecord(log_file=log_file, **record))
            elif 'method' in record:
                batches['http'].append(HTTPRecord(log_file=log_file, **record))
            elif 'server_name_hash' in record:
                batches['ssl'].append(SSLRecord(log_file=log_file, **record))
            elif 'note' in record:
                batches['notice'].append(NoticeRecord(log_file=log_file, **record))
            elif 'name' in record and 'addl' in record:
                batches['weird'].append(WeirdRecord(log_file=log_file, **record))
            elif 'mac_hash' in record and 'assigned_ip_hash' in record:
                batches['dhcp'].append(DHCPRecord(log_file=log_file, **record))
            elif 'event_type' in record:
                batches['radius'].append(RADIUSRecord(log_file=log_file, **record))
            elif 'proto' in record and 'service' in record:
                batches['connection'].append(ConnectionRecord(log_file=log_file, **record))
            else:
                logger.warning(f"Unknown record type, skipping: {record.keys()}")
                continue

            for key, batch_list in batches.items():
                if len(batch_list) >= batch_size:
                    if key == 'connection':
                        records_created += flush_batch(ConnectionRecord, batch_list)
                    elif key == 'dns':
                        records_created += flush_batch(DNSRecord, batch_list)
                    elif key == 'http':
                        records_created += flush_batch(HTTPRecord, batch_list)
                    elif key == 'ssl':
                        records_created += flush_batch(SSLRecord, batch_list)
                    elif key == 'notice':
                        records_created += flush_batch(NoticeRecord, batch_list)
                    elif key == 'weird':
                        records_created += flush_batch(WeirdRecord, batch_list)
                    elif key == 'dhcp':
                        records_created += flush_batch(DHCPRecord, batch_list)
                    elif key == 'radius':
                        records_created += flush_batch(RADIUSRecord, batch_list)

        for key, batch_list in batches.items():
            if key == 'connection':
                records_created += flush_batch(ConnectionRecord, batch_list)
            elif key == 'dns':
                records_created += flush_batch(DNSRecord, batch_list)
            elif key == 'http':
                records_created += flush_batch(HTTPRecord, batch_list)
            elif key == 'ssl':
                records_created += flush_batch(SSLRecord, batch_list)
            elif key == 'notice':
                records_created += flush_batch(NoticeRecord, batch_list)
            elif key == 'weird':
                records_created += flush_batch(WeirdRecord, batch_list)
            elif key == 'dhcp':
                records_created += flush_batch(DHCPRecord, batch_list)
            elif key == 'radius':
                records_created += flush_batch(RADIUSRecord, batch_list)

        log_file.records_count = records_created
        log_file.status = RawLogFile.Status.PROCESSED
        log_file.processing_completed_at = timezone.now()
        log_file.metadata['parser_stats'] = parser.get_stats()
        log_file.save()

        logger.info(f"[STEP 1 COMPLETE] Parsed {records_created} records from {log_file.file_name}")

        # Trigger downstream processing based on file type
        if log_file.file_name.lower().startswith('conn.'):
            aggregate_sessions.delay(log_file_id)
        elif log_file.file_name.lower().startswith('notice.'):
            process_notice_log.delay(log_file_id)
        elif log_file.file_name.lower().startswith('radius.'):
            # RADIUS logs will be linked to sessions later
            pass

        return {
            'status': 'success',
            'log_file_id': log_file_id,
            'records_created': records_created,
        }

    except Exception as e:
        logger.exception(f"[STEP 1 FAILED] Error processing {log_file.file_name}: {e}")
        log_file.status = RawLogFile.Status.FAILED
        log_file.error_message = str(e)
        log_file.save(update_fields=['status', 'error_message', 'updated_at'])

        if self.request.retries < self.max_retries:
            raise self.retry(exc=e, countdown=30 * (2 ** self.request.retries))

        return {'status': 'error', 'message': str(e)}


@shared_task(
    bind=True,
    max_retries=2,
    name='apps.collector.tasks.aggregate_sessions'
)
def aggregate_sessions(self, log_file_id: str):
    """STEP 2: Aggregate connections into sessions (fixed to use ap_identifier)"""
    from apps.collector.models import RawLogFile, ConnectionRecord
    from apps.analysis.models import Session
    from collections import defaultdict
    from datetime import datetime
    import uuid
    import pytz

    try:
        log_file = RawLogFile.objects.get(id=log_file_id)
    except RawLogFile.DoesNotExist:
        logger.error(f"Log file not found: {log_file_id}")
        return {'status': 'error'}

    logger.info(f"[STEP 2] Aggregating sessions for: {log_file.file_name}")

    connections = ConnectionRecord.objects.filter(log_file=log_file).order_by('ts')
    total_connections = connections.count()
    if total_connections == 0:
        logger.warning(f"[STEP 2] No connections found!")
        return {'status': 'warning', 'message': 'No connections'}

    device_connections = defaultdict(list)
    for conn in connections:
        device_connections[conn.orig_h_hash].append(conn)

    logger.info(f"[STEP 2] Found {len(device_connections)} unique devices")

    sessions_created = []
    SESSION_TIMEOUT = 300

    for device_hash, conns in device_connections.items():
        conns.sort(key=lambda x: float(x.ts))

        device_mac_hash = ''
        for conn in conns:
            if conn.orig_l2_addr_hash:
                device_mac_hash = conn.orig_l2_addr_hash
                break

        session_groups = []
        current_group = [conns[0]]
        for conn in conns[1:]:
            gap = float(conn.ts) - float(current_group[-1].ts)
            if gap > SESSION_TIMEOUT:
                session_groups.append(current_group)
                current_group = [conn]
            else:
                current_group.append(conn)
        session_groups.append(current_group)

        for group in session_groups:
            try:
                first = group[0]
                last = group[-1]
                start_ts = float(first.ts)
                end_ts = float(last.ts)
                duration = max(end_ts - start_ts, 0.001)

                try:
                    start_time = datetime.fromtimestamp(start_ts, tz=pytz.utc)
                    end_time = datetime.fromtimestamp(end_ts, tz=pytz.utc)
                except Exception:
                    start_time = timezone.now()
                    end_time = timezone.now()

                FAILED_STATES = {'S0', 'REJ', 'RSTOS0', 'RSTRH'}

                session = Session.objects.create(
                    session_id=f"sess_{uuid.uuid4().hex[:16]}",
                    device_hash=device_hash,
                    device_mac_hash=device_mac_hash,
                    ap_identifier='',   # temporary fallback (was ap_id)
                    data_source=log_file.data_source,
                    dataset_source='LIVE_CAPTURE',
                    start_time=start_time,
                    end_time=end_time,
                    duration=duration,
                    connection_count=len(group),
                    bytes_up=sum(c.orig_bytes or 0 for c in group),
                    bytes_down=sum(c.resp_bytes or 0 for c in group),
                    packets_up=sum(c.orig_pkts or 0 for c in group),
                    packets_down=sum(c.resp_pkts or 0 for c in group),
                    failed_attempts=sum(1 for c in group if c.conn_state in FAILED_STATES),
                    label='unknown',
                    label_source='unknown',
                    metadata={'log_file_id': log_file_id, 'is_external': False}
                )
                session.connections.set(group)
                sessions_created.append(str(session.id))
            except Exception as e:
                logger.error(f"Error creating session: {e}")
                continue

    logger.info(f"[STEP 2 COMPLETE] Created {len(sessions_created)} sessions")

    # After sessions are created, link them with RADIUS records
    for session_id in sessions_created:
        link_radius_to_sessions.delay(session_id)

    if sessions_created:
        extract_features_for_sessions.delay(sessions_created, log_file_id)
    else:
        logger.warning("[STEP 2] No sessions created, skipping feature extraction")

    return {'status': 'success', 'sessions_created': len(sessions_created)}


@shared_task
def link_radius_to_sessions(session_id: str):
    """
    Link a single session to the most frequent RADIUS AP in its time window.
    """
    from apps.collector.models import RADIUSRecord
    from apps.analysis.models import Session, AccessPoint
    from django.db.models import Count

    try:
        session = Session.objects.get(id=session_id)
    except Session.DoesNotExist:
        return

    if not session.device_mac_hash:
        logger.debug(f"No MAC hash for session {session.session_id}")
        return

    # Query RADIUS records for this device within session's time range
    radius_qs = RADIUSRecord.objects.filter(
        mac_hash=session.device_mac_hash,
        timestamp__gte=session.start_time,
        timestamp__lte=session.end_time
    )

    if not radius_qs.exists():
        logger.debug(f"No RADIUS records for session {session.session_id}")
        return

    # Find most frequent called_station_id
    ap_counts = (
        radius_qs.values('called_station_id')
        .annotate(cnt=Count('id'))
        .filter(called_station_id__isnull=False)
        .exclude(called_station_id='')
        .order_by('-cnt')
    )

    if not ap_counts:
        return

    ap_id = ap_counts[0]['called_station_id']

    # Get or create AccessPoint
    ap, created = AccessPoint.objects.get_or_create(
        ap_id=ap_id,
        defaults={'ap_name': ap_id, 'is_active': True}
    )

    # Update session
    session.ap_identifier = ap_id
    session.ap = ap

    # Also try to extract user_hash from first RADIUS record
    first_radius = radius_qs.first()
    if first_radius.user_hash:
        session.user_hash = first_radius.user_hash

    # Count reauths and failures (optional)
    reauth_count = radius_qs.filter(
        event_type__in=['AUTH_ACCEPT', 'ACCT_START']
    ).count()
    fail_count = radius_qs.filter(event_type='AUTH_REJECT').count()
    if reauth_count:
        session.reauth_count = reauth_count
    if fail_count:
        session.failed_attempts = fail_count

    session.save(update_fields=[
        'ap_identifier', 'ap', 'user_hash',
        'reauth_count', 'failed_attempts', 'updated_at'
    ])

    logger.debug(
        f"Linked AP {ap_id} to session {session.session_id} "
        f"(records: {radius_qs.count()})"
    )


@shared_task
def process_notice_log(log_file_id: str):
    """Create alerts from Zeek notice.log entries"""
    from apps.collector.models import NoticeRecord
    from apps.detection.alert_manager import AlertManager

    notices = NoticeRecord.objects.filter(log_file_id=log_file_id)
    alert_manager = AlertManager()
    alerts_created = 0

    for notice in notices:
        # Try to find an associated session (by time and IP hash)
        from apps.analysis.models import Session
        session = None
        if notice.src_hash:
            time_window = timedelta(seconds=30)
            session = Session.objects.filter(
                device_hash=notice.src_hash,
                start_time__lte=notice.ts + time_window,
                end_time__gte=notice.ts - time_window
            ).first()

        alert = alert_manager.create_alert_from_notice(notice, session=session)
        if alert:
            alerts_created += 1

    logger.info(f"Created {alerts_created} alerts from notice.log {log_file_id}")
    return {'status': 'success', 'alerts_created': alerts_created}


@shared_task
def enrich_sessions_with_extra_logs(session_ids: list, log_file_id: str = None):
    """
    Enrich sessions with DNS and HTTP statistics.
    Call this after feature extraction (optional).
    """
    from apps.analysis.models import Session, SessionFeatures
    from apps.collector.models import DNSRecord, HTTPRecord

    for session_id in session_ids:
        try:
            session = Session.objects.get(id=session_id)
            features, _ = SessionFeatures.objects.get_or_create(session=session)

            # Get time range as timestamps
            start_ts = session.start_time.timestamp()
            end_ts = session.end_time.timestamp() if session.end_time else start_ts + 3600

            # DNS stats
            dns_queries = DNSRecord.objects.filter(
                orig_h_hash=session.device_hash,
                ts__gte=start_ts,
                ts__lte=end_ts
            )
            features.dns_unique_queries = dns_queries.values('query_hash').distinct().count()
            nxdomain = dns_queries.filter(rcode_name='NXDOMAIN').count()
            features.dns_nxdomain_rate = nxdomain / max(1, dns_queries.count())
            # Note: these fields are not in SessionFeatures by default; you would need to add them in models.
            # For now we store in metadata or skip.
            # We'll store in session.metadata for demonstration.
            session.metadata['dns_unique_queries'] = features.dns_unique_queries
            session.metadata['dns_nxdomain_rate'] = features.dns_nxdomain_rate

            # HTTP stats
            http_records = HTTPRecord.objects.filter(
                orig_h_hash=session.device_hash,
                ts__gte=start_ts,
                ts__lte=end_ts
            )
            session.metadata['http_unique_hosts'] = http_records.values('host_hash').distinct().count()
            session.metadata['http_unique_user_agents'] = http_records.values('user_agent').distinct().count()
            session.save(update_fields=['metadata'])

        except Exception as e:
            logger.error(f"Error enriching session {session_id}: {e}")

    logger.info(f"Enriched {len(session_ids)} sessions with DNS/HTTP stats")
    return {'status': 'success', 'enriched': len(session_ids)}


@shared_task(
    bind=True,
    name='apps.collector.tasks.extract_features_for_sessions'
)
def extract_features_for_sessions(self, session_ids: list, log_file_id: str = None):
    """STEP 3: Extract ML features from sessions"""
    from apps.analysis.models import Session, SessionFeatures, FlowFeatures
    from apps.analysis.feature_extractor import FeatureExtractor

    logger.info(f"[STEP 3] Extracting features for {len(session_ids)} sessions")

    extractor = FeatureExtractor()
    features_created = 0
    failed = 0
    sessions_with_features = []

    for session_id in session_ids:
        try:
            session = Session.objects.get(id=session_id)
            connections = session.connections.all()

            if not connections.exists():
                logger.warning(f"[STEP 3] No connections for session {session.session_id}")
                failed += 1
                continue

            # Skip if already has features
            if SessionFeatures.objects.filter(session=session).exists():
                sessions_with_features.append(session_id)
                continue

            # Extract features
            features = extractor.extract_session_features(session, connections)
            features.save()
            features_created += 1
            sessions_with_features.append(session_id)

            logger.debug(
                f"[STEP 3] Features created for {session.session_id}: "
                f"risk={features.success_ratio:.2f}"
            )

            # Extract flow features
            for conn in connections:
                try:
                    if not FlowFeatures.objects.filter(connection=conn).exists():
                        flow = extractor.extract_flow_features(conn, session)
                        flow.save()
                except Exception as e:
                    logger.debug(f"Flow feature error: {e}")

        except Session.DoesNotExist:
            failed += 1
        except Exception as e:
            logger.error(f"[STEP 3] Error extracting features: {e}")
            failed += 1

    logger.info(
        f"[STEP 3 COMPLETE] Features: {features_created} created, "
        f"{failed} failed, {len(sessions_with_features)} ready for inference"
    )

    # AUTO-TRIGGER STEP 4 - ML Inference
    if sessions_with_features:
        logger.info(f"[STEP 3] Triggering ML inference...")
        run_ml_inference.delay(sessions_with_features, log_file_id)
    else:
        logger.warning("[STEP 3] No sessions with features, skipping inference")

    return {
        'status': 'success',
        'features_created': features_created,
        'sessions_ready': len(sessions_with_features),
        'failed': failed,
    }


@shared_task(
    bind=True,
    name='apps.collector.tasks.run_ml_inference'
)
def run_ml_inference(self, session_ids: list, log_file_id: str = None):
    """STEP 4: Run ML inference and generate alerts"""
    import numpy as np
    import os
    from apps.analysis.models import Session
    from apps.analysis.ml_engine import AnomalyDetector
    from apps.analysis.risk_scorer import RiskScorer
    from apps.detection.models import MLModel, DetectionResult
    from apps.detection.alert_manager import AlertManager
    from django.conf import settings

    logger.info(f"[STEP 4] ML inference for {len(session_ids)} sessions")

    # Get active model
    model_record = MLModel.objects.filter(
        is_default=True,
        status='ACTIVE'
    ).first()

    if not model_record:
        logger.warning("[STEP 4] No active model! Training automatically...")
        auto_train_model.delay()
        return {'status': 'warning', 'message': 'No model - auto training triggered'}

    # Find model file
    model_path = _find_model_file(model_record, settings)

    if not model_path:
        logger.error(f"[STEP 4] Model file not found! Retraining...")
        auto_train_model.delay()
        return {'status': 'error', 'message': 'Model file missing'}

    # Load model
    detector = None
    try:
        if model_record.model_type in ['ISOLATION_FOREST', 'ONE_CLASS_SVM']:
            detector = AnomalyDetector(model_type=model_record.model_type.lower())
        else:
            detector = SupervisedClassifier(model_type=model_record.model_type.lower())
        detector.load_model(model_path)
        logger.info(f"[STEP 4] Model loaded: {model_record.name} ({model_record.model_type})")
    except Exception as e:
        logger.error(f"[STEP 4] Cannot load model: {e}")
        return {'status': 'error', 'message': str(e)}

    risk_scorer = RiskScorer()
    alert_manager = AlertManager()
    threshold = getattr(settings, 'ANOMALY_THRESHOLD', 0.7)

    results_created = 0
    alerts_created = 0
    errors = 0
    batch_id = f"auto_{timezone.now().strftime('%Y%m%d_%H%M%S')}"

    for session_id in session_ids:
        try:
            session = Session.objects.select_related('features').get(id=session_id)

            # Get features
            try:
                features = session.features
            except Exception:
                logger.debug(f"No features for {session.session_id}")
                continue

            if not features or not features.feature_vector:
                continue

            # Run ML prediction
            X = np.array([features.feature_vector])
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

            predictions, raw_scores = detector.predict(X)
            anomaly_proba = detector.predict_proba(X)

            anomaly_score = float(anomaly_proba[0])
            prediction = 'anomaly' if predictions[0] == -1 else 'normal'

            # Calculate risk
            features_dict = _build_features_dict(features)
            risk_assessment = risk_scorer.calculate_risk_score(
                anomaly_score=anomaly_score,
                features=features_dict
            )

            # Update session
            session.risk_score = risk_assessment.risk_score
            session.label = 'anomaly' if prediction == 'anomaly' else 'normal'
            session.save(update_fields=['risk_score', 'label', 'updated_at'])

            # Create detection result
            detection_result, _ = DetectionResult.objects.update_or_create(
                session=session,
                model=model_record,
                defaults={
                    'anomaly_score': anomaly_score,
                    'risk_score': risk_assessment.risk_score,
                    'confidence': risk_assessment.confidence,
                    'prediction': prediction,
                    'top_features': risk_assessment.contributing_factors[:5],
                    'batch_id': batch_id,
                }
            )

            results_created += 1

            logger.info(
                f"[STEP 4] Session {session.session_id[:20]} → "
                f"prediction={prediction} | "
                f"anomaly_score={anomaly_score:.3f} | "
                f"risk_score={risk_assessment.risk_score:.3f} | "
                f"risk_level={risk_assessment.risk_level.value}"
            )

            # Generate alert if needed
            if risk_assessment.risk_score >= threshold:
                existing = Alert.objects.filter(session=session, status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']).exists()

                if not existing:
                    alert = alert_manager.create_alert(
                        detection_result=detection_result,
                        risk_assessment=risk_assessment,
                        session=session
                    )
                    if alert:
                        alerts_created += 1
                        logger.warning(
                            f"[ALERT CREATED] {alert.alert_id} | "
                            f"Severity: {alert.severity} | "
                            f"Risk: {alert.risk_score:.2%}"
                        )

        except Exception as e:
            logger.error(f"[STEP 4] Error for session {session_id}: {e}")
            errors += 1

    logger.info(
        f"[STEP 4 COMPLETE] Results={results_created}, "
        f"Alerts={alerts_created}, Errors={errors}"
    )

    # AUTO-TRIGGER STEP 5
    update_realtime_stats.delay(log_file_id)
    run_flow_inference.delay(str(session.id))
    return {
        'status': 'success',
        'results_created': results_created,
        'alerts_created': alerts_created,
        'errors': errors,
        'batch_id': batch_id,
    }


# @shared_task(
#     bind=True,
#     name='apps.collector.tasks.extract_features_for_sessions'
# )
# def extract_features_for_sessions(self, session_ids: list, log_file_id: str = None):
#     """
#     STEP 3: Extract ML features from sessions
#     Then automatically triggers ML inference
#     """
#     from apps.analysis.models import Session, SessionFeatures, FlowFeatures
#     from apps.analysis.feature_extractor import FeatureExtractor

#     logger.info(f"[STEP 3] Extracting features for {len(session_ids)} sessions")

#     extractor = FeatureExtractor()
#     features_created = 0
#     flow_features_created = 0
#     failed = 0

#     for session_id in session_ids:
#         try:
#             session = Session.objects.get(id=session_id)
#             connections = session.connections.all()

#             if not connections.exists():
#                 logger.warning(f"No connections for session {session.session_id}")
#                 continue

#             # Skip if features already exist
#             if SessionFeatures.objects.filter(session=session).exists():
#                 continue

#             # Extract session features
#             features = extractor.extract_session_features(session, connections)
#             features.save()
#             features_created += 1

#             # Extract flow features for each connection
#             for conn in connections:
#                 try:
#                     if not FlowFeatures.objects.filter(connection=conn).exists():
#                         flow = extractor.extract_flow_features(conn, session)
#                         flow.save()
#                         flow_features_created += 1
#                 except Exception as e:
#                     logger.debug(f"Flow feature error: {e}")
#                     continue

#         except Session.DoesNotExist:
#             logger.warning(f"Session not found: {session_id}")
#             failed += 1
#         except Exception as e:
#             logger.error(f"Feature extraction error for session {session_id}: {e}")
#             failed += 1

#     logger.info(
#         f"[STEP 3 COMPLETE] Created {features_created} session features, "
#         f"{flow_features_created} flow features, {failed} failed"
#     )

#     # AUTO-TRIGGER STEP 4
#     if features_created > 0:
#         run_ml_inference.delay(session_ids, log_file_id)

#     return {
#         'status': 'success',
#         'features_created': features_created,
#         'flow_features_created': flow_features_created,
#         'failed': failed,
#     }


# @shared_task(
#     bind=True,
#     name='apps.collector.tasks.run_ml_inference'
# )
# def run_ml_inference(self, session_ids: list, log_file_id: str = None):
#     """
#     STEP 4: Run ML model inference on sessions
#     Then automatically generates alerts if needed
#     """
#     import numpy as np
#     import os
#     from apps.analysis.models import Session, SessionFeatures
#     from apps.analysis.ml_engine import AnomalyDetector
#     from apps.analysis.risk_scorer import RiskScorer
#     from apps.detection.models import MLModel, DetectionResult
#     from apps.detection.alert_manager import AlertManager
#     from django.conf import settings

#     logger.info(f"[STEP 4] Running ML inference on {len(session_ids)} sessions")

#     # Get active model
#     model_record = MLModel.objects.filter(
#         is_default=True,
#         status='ACTIVE'
#     ).first()

#     if not model_record:
#         logger.warning(
#             "[STEP 4] No active ML model found! "
#             "Training model automatically..."
#         )
#         # Auto-train if no model exists
#         auto_train_model.delay()
#         return {
#             'status': 'warning',
#             'message': 'No model available, auto-training triggered'
#         }

#     # Find model file
#     model_path = _find_model_file(model_record, settings)

#     if not model_path:
#         logger.error(f"[STEP 4] Model file not found for {model_record.name}")
#         auto_train_model.delay()
#         return {'status': 'error', 'message': 'Model file missing, retraining'}

#     # Load model
#     try:
#         detector = AnomalyDetector()
#         detector.load_model(model_path)
#     except Exception as e:
#         logger.error(f"[STEP 4] Failed to load model: {e}")
#         return {'status': 'error', 'message': str(e)}

#     risk_scorer = RiskScorer()
#     alert_manager = AlertManager()

#     results_created = 0
#     alerts_created = 0
#     errors = 0

#     batch_id = f"auto_{log_file_id or 'manual'}_{timezone.now().strftime('%Y%m%d_%H%M%S')}"

#     for session_id in session_ids:
#         try:
#             session = Session.objects.select_related('features').get(id=session_id)

#             if not hasattr(session, 'features') or not session.features:
#                 logger.debug(f"No features for session {session.session_id}")
#                 continue

#             features = session.features
#             if not features.feature_vector:
#                 continue

#             # Run ML prediction
#             X = np.array([features.feature_vector])
#             X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

#             predictions, raw_scores = detector.predict(X)
#             anomaly_proba = detector.predict_proba(X)

#             anomaly_score = float(anomaly_proba[0])
#             prediction = 'anomaly' if predictions[0] == -1 else 'normal'

#             # Build features dict for risk scorer
#             features_dict = _build_features_dict(features)

#             # Calculate risk score
#             risk_assessment = risk_scorer.calculate_risk_score(
#                 anomaly_score=anomaly_score,
#                 features=features_dict
#             )

#             # Update session risk score
#             session.risk_score = risk_assessment.risk_score
#             if prediction == 'anomaly':
#                 session.label = 'anomaly'
#             else:
#                 session.label = 'normal'
#             session.save(update_fields=['risk_score', 'label', 'updated_at'])

#             # Create detection result
#             detection_result, created = DetectionResult.objects.update_or_create(
#                 session=session,
#                 model=model_record,
#                 defaults={
#                     'anomaly_score': anomaly_score,
#                     'risk_score': risk_assessment.risk_score,
#                     'confidence': risk_assessment.confidence,
#                     'prediction': prediction,
#                     'top_features': risk_assessment.contributing_factors[:5],
#                     'batch_id': batch_id,
#                 }
#             )

#             results_created += 1

#             # Generate alert if risk is high enough
#             threshold = getattr(settings, 'ANOMALY_THRESHOLD', 0.7)
#             if risk_assessment.risk_score >= threshold:
#                 existing_alert = session.alerts.filter(
#                     status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
#                 ).exists()

#                 if not existing_alert:
#                     alert = alert_manager.create_alert(
#                         detection_result=detection_result,
#                         risk_assessment=risk_assessment,
#                         session=session
#                     )
#                     if alert:
#                         alerts_created += 1
#                         logger.info(
#                             f"[ALERT] {alert.alert_id} | "
#                             f"Severity: {alert.severity} | "
#                             f"Risk: {alert.risk_score:.2%} | "
#                             f"Session: {session.session_id}"
#                         )

#         except Exception as e:
#             logger.error(f"[STEP 4] Error scoring session {session_id}: {e}")
#             errors += 1

#     logger.info(
#         f"[STEP 4 COMPLETE] Results: {results_created}, "
#         f"Alerts: {alerts_created}, Errors: {errors}"
#     )

#     # AUTO-TRIGGER STEP 5: Real-time dashboard update
#     if results_created > 0:
#         update_realtime_stats.delay(log_file_id)

#     return {
#         'status': 'success',
#         'results_created': results_created,
#         'alerts_created': alerts_created,
#         'errors': errors,
#         'batch_id': batch_id,
#     }


@shared_task(name='apps.collector.tasks.update_realtime_stats')
def update_realtime_stats(log_file_id: str = None):
    """
    STEP 5: Update real-time statistics cache for dashboard
    """
    from django.core.cache import cache
    from apps.analysis.models import Session
    from apps.detection.models import Alert, DetectionResult
    from django.db.models import Avg, Count, Max
    from datetime import timedelta

    logger.info("[STEP 5] Updating real-time statistics...")

    now = timezone.now()

    # Last 1 minute stats
    one_min_ago = now - timedelta(minutes=1)
    stats_1min = _calculate_period_stats(one_min_ago, now, '1 minute')

    # Last 5 minutes stats
    five_min_ago = now - timedelta(minutes=5)
    stats_5min = _calculate_period_stats(five_min_ago, now, '5 minutes')

    # Last 1 hour stats
    one_hour_ago = now - timedelta(hours=1)
    stats_1hour = _calculate_period_stats(one_hour_ago, now, '1 hour')

    # Last 24 hours stats
    one_day_ago = now - timedelta(hours=24)
    stats_24hour = _calculate_period_stats(one_day_ago, now, '24 hours')

    # Overall stats
    overall_stats = {
        'total_sessions': Session.objects.count(),
        'total_alerts': Alert.objects.count(),
        'open_alerts': Alert.objects.filter(
            status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
        ).count(),
        'critical_alerts': Alert.objects.filter(
            severity='CRITICAL',
            status='NEW'
        ).count(),
        'high_alerts': Alert.objects.filter(
            severity='HIGH',
            status='NEW'
        ).count(),
        'avg_risk_score': Session.objects.filter(
            risk_score__isnull=False
        ).aggregate(avg=Avg('risk_score'))['avg'] or 0,
    }

    realtime_data = {
        'timestamp': now.isoformat(),
        'last_1_minute': stats_1min,
        'last_5_minutes': stats_5min,
        'last_1_hour': stats_1hour,
        'last_24_hours': stats_24hour,
        'overall': overall_stats,
        'last_updated': now.isoformat(),
    }

    # Cache for 30 seconds
    cache.set('realtime_stats', realtime_data, 30)
    cache.set('last_analysis_time', now.isoformat(), 3600)

    logger.info(
        f"[STEP 5 COMPLETE] Stats updated: "
        f"1min={stats_1min['sessions']} sessions, "
        f"{stats_1min['alerts']} alerts"
    )

    return realtime_data


@shared_task(name='apps.collector.tasks.auto_train_model')
def auto_train_model():
    """
    Auto-train model when no active model exists
    Called automatically when inference fails due to missing model
    """
    from apps.analysis.models import SessionFeatures
    from apps.detection.models import MLModel

    logger.info("[AUTO-TRAIN] Starting automatic model training...")

    feature_count = SessionFeatures.objects.filter(
        feature_vector__isnull=False
    ).count()

    if feature_count < 5:
        logger.warning(
            f"[AUTO-TRAIN] Only {feature_count} features, "
            "generating synthetic data..."
        )
        from django.core.management import call_command
        call_command(
            'train_model',
            generate_synthetic=True,
            run_inference=False,
            force=True,
            verbosity=0
        )
    else:
        from django.core.management import call_command
        call_command(
            'train_model',
            run_inference=False,
            force=True,
            verbosity=0
        )

    logger.info("[AUTO-TRAIN] Model training complete")


# ============================================================
# Scheduled Tasks (Run via Celery Beat)
# ============================================================

@shared_task(name='apps.collector.tasks.periodic_analysis')
def periodic_analysis():
    """
    Runs every minute via Celery Beat
    Analyzes any unprocessed sessions and updates real-time stats
    """
    from apps.analysis.models import Session, SessionFeatures
    from apps.detection.models import MLModel

    logger.info("[PERIODIC] Running periodic analysis...")

    # Find sessions that need scoring
    unscored_sessions = Session.objects.filter(
        risk_score__isnull=True,
        features__isnull=False
    ).exclude(
        session_id__startswith='synthetic_'
    )

    unscored_count = unscored_sessions.count()

    if unscored_count > 0:
        logger.info(f"[PERIODIC] Found {unscored_count} unscored sessions")
        session_ids = list(unscored_sessions.values_list('id', flat=True))
        session_ids = [str(sid) for sid in session_ids]

        # Check if model exists
        model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
        if model:
            run_ml_inference.delay(session_ids)
        else:
            auto_train_model.delay()

    # Update real-time stats
    update_realtime_stats.delay()

    return {
        'unscored_sessions': unscored_count,
        'timestamp': timezone.now().isoformat()
    }


@shared_task(name='apps.collector.tasks.generate_network_report')
def generate_network_report(period: str = '1hour'):
    """
    Generate network activity report – FIXED: use ap_identifier instead of ap_id.
    """
    from apps.analysis.models import Session
    from apps.detection.models import Alert, DetectionResult
    from django.db.models import Avg, Count, Sum, Max, Min
    from datetime import timedelta

    now = timezone.now()
    periods = {
        '1min': timedelta(minutes=1),
        '5min': timedelta(minutes=5),
        '15min': timedelta(minutes=15),
        '1hour': timedelta(hours=1),
        '24hour': timedelta(hours=24),
    }
    delta = periods.get(period, timedelta(hours=1))
    start_time = now - delta

    sessions = Session.objects.filter(start_time__gte=start_time)
    alerts = Alert.objects.filter(created_at__gte=start_time)
    detections = DetectionResult.objects.filter(created_at__gte=start_time)

    session_stats = sessions.aggregate(
        count=Count('id'),
        avg_risk=Avg('risk_score'),
        max_risk=Max('risk_score'),
        total_bytes_up=Sum('bytes_up'),
        total_bytes_down=Sum('bytes_down'),
        total_packets_up=Sum('packets_up'),
        total_packets_down=Sum('packets_down'),
    )

    alert_breakdown = {
        'total': alerts.count(),
        'by_severity': dict(
            alerts.values('severity')
            .annotate(count=Count('id'))
            .values_list('severity', 'count')
        ),
        'by_status': dict(
            alerts.values('status')
            .annotate(count=Count('id'))
            .values_list('status', 'count')
        ),
        'critical': alerts.filter(severity='CRITICAL').count(),
        'high': alerts.filter(severity='HIGH').count(),
    }

    detection_breakdown = {
        'total': detections.count(),
        'anomalies': detections.filter(prediction='anomaly').count(),
        'normal': detections.filter(prediction='normal').count(),
        'avg_anomaly_score': detections.aggregate(avg=Avg('anomaly_score'))['avg'] or 0,
    }

    top_risky = list(
        sessions.filter(risk_score__isnull=False)
        .values('device_hash')
        .annotate(
            max_risk=Max('risk_score'),
            session_count=Count('id'),
            alert_count=Count('alerts')
        )
        .order_by('-max_risk')[:10]
    )

    # FIXED: use ap_identifier
    top_aps = list(
        sessions.values('ap_identifier')
        .annotate(
            session_count=Count('id'),
            avg_risk=Avg('risk_score'),
            alert_count=Count('alerts')
        )
        .order_by('-alert_count')[:5]
    )

    report = {
        'period': period,
        'start_time': start_time.isoformat(),
        'end_time': now.isoformat(),
        'sessions': {
            'count': session_stats['count'] or 0,
            'avg_risk_score': round(session_stats['avg_risk'] or 0, 4),
            'max_risk_score': round(session_stats['max_risk'] or 0, 4),
            'total_bytes_up': session_stats['total_bytes_up'] or 0,
            'total_bytes_down': session_stats['total_bytes_down'] or 0,
            'total_packets_up': session_stats['total_packets_up'] or 0,
            'total_packets_down': session_stats['total_packets_down'] or 0,
        },
        'alerts': alert_breakdown,
        'detections': detection_breakdown,
        'top_risky_devices': top_risky,
        'top_access_points': top_aps,
    }

    from django.core.cache import cache
    cache.set(f'network_report_{period}', report, 120)

    logger.info(f"[REPORT] {period}: {session_stats['count'] or 0} sessions, {alert_breakdown['total']} alerts")
    return report


# ============================================================
# Helper Functions
# ============================================================

def _find_model_file(model_record, settings):
    """Find model file on disk"""
    import os

    if not model_record.model_file:
        return None

    # Try FileField path
    try:
        path = model_record.model_file.path
        if os.path.exists(path):
            return path
    except Exception:
        pass

    # Try stored name as absolute path
    stored_name = model_record.model_file.name
    if os.path.exists(stored_name):
        return stored_name

    # Search in common locations
    filename = os.path.basename(stored_name)
    search_locations = [
        os.path.join(settings.MEDIA_ROOT, 'ml_models', filename),
        os.path.join(settings.BASE_DIR, 'ml_models', 'trained', filename),
        os.path.join(settings.BASE_DIR, 'media', 'ml_models', filename),
    ]

    for location in search_locations:
        if os.path.exists(location):
            return location

    return None


def _build_features_dict(features):
    """Build features dictionary from SessionFeatures object"""
    return {
        'duration_seconds': features.duration_seconds or 0,
        'time_of_day': features.time_of_day or 0,
        'total_bytes': features.total_bytes or 0,
        'total_packets': features.total_packets or 0,
        'bytes_per_second': features.bytes_per_second or 0,
        'packets_per_second': features.packets_per_second or 0,
        'upload_download_ratio': features.upload_download_ratio or 0,
        'packets_upload_ratio': features.packets_upload_ratio or 0,
        'unique_dest_ips': features.unique_dest_ips or 0,
        'unique_dest_ports': features.unique_dest_ports or 0,
        'unique_protocols': features.unique_protocols or 0,
        'unique_services': features.unique_services or 0,
        'tcp_count': features.tcp_count or 0,
        'udp_count': features.udp_count or 0,
        'successful_connections': features.successful_connections or 0,
        'failed_connections': features.failed_connections or 0,
        'rejected_connections': features.rejected_connections or 0,
        'success_ratio': features.success_ratio or 0,
        'connection_rate': features.connection_rate or 0,
        'ssh_count': features.ssh_count or 0,
        'avg_packet_size': features.avg_packet_size or 0,
        'std_packet_size': features.std_packet_size or 0,
    }


def _calculate_period_stats(start_time, end_time, period_name: str) -> dict:
    """Calculate statistics for a time period"""
    from apps.analysis.models import Session
    from apps.detection.models import Alert, DetectionResult
    from django.db.models import Avg, Count, Max

    sessions = Session.objects.filter(
        start_time__gte=start_time,
        start_time__lte=end_time
    )

    alerts = Alert.objects.filter(
        created_at__gte=start_time,
        created_at__lte=end_time
    )

    detections = DetectionResult.objects.filter(
        created_at__gte=start_time,
        created_at__lte=end_time
    )

    session_stats = sessions.aggregate(
        count=Count('id'),
        avg_risk=Avg('risk_score'),
        max_risk=Max('risk_score'),
    )

    return {
        'period': period_name,
        'sessions': session_stats['count'] or 0,
        'alerts': alerts.count(),
        'critical_alerts': alerts.filter(severity='CRITICAL').count(),
        'high_alerts': alerts.filter(severity='HIGH').count(),
        'anomalies_detected': detections.filter(prediction='anomaly').count(),
        'avg_risk_score': round(session_stats['avg_risk'] or 0, 4),
        'max_risk_score': round(session_stats['max_risk'] or 0, 4),
    }

@shared_task(name='apps.collector.tasks.run_flow_inference')
def run_flow_inference(session_id: str):
    """Populate anomaly_score and alert_flag for flows of a session."""
    from apps.analysis.models import Session, FlowFeatures
    from django.conf import settings

    try:
        session = Session.objects.get(id=session_id)
    except Session.DoesNotExist:
        return

    flows = FlowFeatures.objects.filter(session=session, anomaly_score__isnull=True)
    threshold = getattr(settings, 'ANOMALY_THRESHOLD', 0.7)

    for flow in flows:
        # Use session's risk score as a placeholder (you can replace with a real flow model)
        flow.anomaly_score = session.risk_score if session.risk_score is not None else 0.5
        flow.alert_flag = flow.anomaly_score > threshold
        flow.save(update_fields=['anomaly_score', 'alert_flag'])