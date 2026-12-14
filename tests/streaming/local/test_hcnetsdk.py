from __future__ import annotations

import ast
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
import errno
import hashlib
import hmac
from pathlib import Path
import socket
import struct
from threading import Event, Thread
import time
from typing import Any

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA
import pytest

from pyezvizapi.exceptions import (
    DeviceException,
    EzvizLocalSdkDeadlineExpired,
    PyEzvizError,
)
from pyezvizapi.streaming.local.hcnetsdk.api import (
    EZVIZ_CAS_PTZ_COMMAND_MAP,
    EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE,
    EZVIZ_HCNETUTIL_LOGIN_V40,
    EZVIZ_LAN_ACTIVITY_CHANNEL_HANDOFF,
    EZVIZ_LAN_MAIN_STREAM_TYPE,
    EZVIZ_LAN_MAIN_VIDEO_LEVEL,
    EZVIZ_LAN_PLAYBACK_VIDEO_TYPE_MAP,
    EZVIZ_LAN_PTZ_ACTION_RESET,
    EZVIZ_LAN_PTZ_ACTION_START,
    EZVIZ_LAN_PTZ_ACTION_STOP,
    EZVIZ_LAN_PTZ_COMMAND_MAP,
    EZVIZ_LAN_PTZ_PRESET_COMMANDS,
    EZVIZ_LAN_PTZ_SPEED_DEFAULT,
    EZVIZ_LAN_SUB_STREAM_TYPE,
    EZVIZ_LAN_SUB_VIDEO_LEVEL,
    EZVIZ_LOCAL_SDK_PRE_START_COMMAND,
    EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
    EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND,
    EZVIZ_PLAY_DATA_INFO_LOGIN_PLAY_DEVICE,
    EZVIZ_PLAYER_EXTRA_CHANNEL_NO,
    EZVIZ_PLAYER_EXTRA_DEVICE_ID,
    EZVIZ_PLAYER_EXTRA_LAN_FLAG,
    EZVIZ_PLAYER_EXTRA_LAN_USERID,
    EZVIZ_PLAYER_EXTRA_WIFI_SSID,
    EZVIZ_PLAYER_LAN_FLAG_HCNETSDK,
    EZVIZ_PREPLAY_SPS_TYPE,
    EZVIZ_PREVIEW_BACK_START_LAN_VIDEO_PLAY,
    EZVIZ_STREAM_INHIBIT_LAN,
    EZVIZ_STREAM_SOURCE_LIVE_MINE,
    EZVIZ_STREAM_TIMEOUT_MS,
    HCNETSDK_CLEANUP,
    HCNETSDK_CLOSE_ALARM_CHAN_V30,
    HCNETSDK_CLOSE_FORMAT_HANDLE,
    HCNETSDK_COMMAND_CANDIDATE_CONTROL,
    HCNETSDK_COMMAND_CANDIDATE_SETTINGS_LOGIN,
    HCNETSDK_COMMAND_PORT_PTZ_CONTROL_COMMAND_ID,
    HCNETSDK_DEFAULT_RTSP_PORT,
    HCNETSDK_DEFAULT_SERVER_PORT,
    HCNETSDK_DEFAULT_TLS_PORT,
    HCNETSDK_DEVICE_ABILITY_BUFFER_TOO_SMALL_ERROR,
    HCNETSDK_DEVICE_ABILITY_DEFAULT_OUTPUT_BUFFER_SIZE,
    HCNETSDK_DEVICE_ABILITY_RETRY_OUTPUT_BUFFER_SIZE,
    HCNETSDK_DEVICE_ABILITY_RN_OUTPUT_BUFFER_SIZE,
    HCNETSDK_EZVIZ_CONNECT_MODE_PUT,
    HCNETSDK_EZVIZ_DEFAULT_USERNAME,
    HCNETSDK_EZVIZ_LAN_PASSWORD_KEY_PREFIX,
    HCNETSDK_EZVIZ_LAN_PASSWORD_PREF_SUFFIX,
    HCNETSDK_EZVIZ_LOCAL_USERNAME,
    HCNETSDK_EZVIZ_NET_CONFIG_UPLOAD_PUT,
    HCNETSDK_EZVIZ_SERVICES_SWITCH_GET,
    HCNETSDK_EZVIZ_SERVICES_SWITCH_PUT,
    HCNETSDK_EZVIZ_SETTINGS_ACCOUNT_PASSWORD_ERROR,
    HCNETSDK_EZVIZ_SETTINGS_ACCOUNT_PASSWORD_LOCKED_ERROR,
    HCNETSDK_EZVIZ_SETTINGS_ERROR_BASE,
    HCNETSDK_FILECOND_FIELD_ORDER,
    HCNETSDK_FIND_CLOSE_V30,
    HCNETSDK_FIND_FILE_FAILED,
    HCNETSDK_FIND_FILE_V30,
    HCNETSDK_FIND_NEXT_FILE_EXCEPTION,
    HCNETSDK_FIND_NEXT_FILE_IS_FINDING,
    HCNETSDK_FIND_NEXT_FILE_NO_FILE,
    HCNETSDK_FIND_NEXT_FILE_NO_MORE_FILE,
    HCNETSDK_FIND_NEXT_FILE_SUCCESS,
    HCNETSDK_FIND_NEXT_FILE_V30,
    HCNETSDK_FINDDATA_V30_FIELD_ORDER,
    HCNETSDK_FORMAT_DISK,
    HCNETSDK_GET_DEVICE_ABILITY,
    HCNETSDK_GET_DOWNLOAD_POS,
    HCNETSDK_GET_DVR_CONFIG,
    HCNETSDK_GET_ERROR_MSG,
    HCNETSDK_GET_FILE_BY_NAME,
    HCNETSDK_GET_FILE_BY_TIME,
    HCNETSDK_GET_FILE_FAILED,
    HCNETSDK_GET_FORMAT_PROGRESS,
    HCNETSDK_GET_LAST_ERROR,
    HCNETSDK_GET_SDK_BUILD_VERSION,
    HCNETSDK_GET_SDK_VERSION,
    HCNETSDK_INIT,
    HCNETSDK_LOCAL_ABILITY_PARSE_CFG_FIELD_ORDER,
    HCNETSDK_LOCAL_PTZ_CFG_FIELD_ORDER,
    HCNETSDK_LOGIN_V40,
    HCNETSDK_LOGOUT_V30,
    HCNETSDK_MAKE_KEYFRAME_MAIN,
    HCNETSDK_MAKE_KEYFRAME_SUB,
    HCNETSDK_PLAY_CONVERT,
    HCNETSDK_PLAYAUDIOVOLUME,
    HCNETSDK_PLAYBACK_BY_TIME_V40,
    HCNETSDK_PLAYBACK_CAPTURE_FILE,
    HCNETSDK_PLAYBACK_CONTROL_V40,
    HCNETSDK_PLAYBACK_FAILED,
    HCNETSDK_PLAYBACK_FILE_TYPE_ALL,
    HCNETSDK_PLAYBACK_LOCK_STATE_ALL,
    HCNETSDK_PLAYCOND_FIELD_ORDER,
    HCNETSDK_PLAYFAST,
    HCNETSDK_PLAYPAUSE,
    HCNETSDK_PLAYRESTART,
    HCNETSDK_PLAYSLOW,
    HCNETSDK_PLAYSTART,
    HCNETSDK_PLAYSTARTAUDIO,
    HCNETSDK_PLAYSTOPAUDIO,
    HCNETSDK_PTZ_CONTROL_WITH_SPEED_OTHER,
    HCNETSDK_PTZ_PRESET_OTHER,
    HCNETSDK_REALDATA_CALLBACK_V30,
    HCNETSDK_REALPLAY_V30,
    HCNETSDK_SECRET_KEY_TYPE_AES,
    HCNETSDK_SET_CONNECT_TIME,
    HCNETSDK_SET_DVR_CONFIG,
    HCNETSDK_SET_PLAY_DATA_CALLBACK,
    HCNETSDK_SET_PLAY_DATA_CALLBACK_V40,
    HCNETSDK_SET_PLAYBACK_ES_CALLBACK,
    HCNETSDK_SET_PLAYBACK_RESPONSE_CALLBACK,
    HCNETSDK_SET_PLAYBACK_SECRET_KEY,
    HCNETSDK_SET_SDK_LOCAL_CFG,
    HCNETSDK_SET_TRANS_TYPE,
    HCNETSDK_SETUP_ALARM_CHAN_V30,
    HCNETSDK_SETUP_ALARM_CHAN_V41,
    HCNETSDK_SETUPALARM_PARAM_FIELD_ORDER,
    HCNETSDK_STDXML_ANDROID_REQUEST_BUFFER_SIZE,
    HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID,
    HCNETSDK_STDXML_COMMAND_PORT_EXTRA_RESERVED_SIZE,
    HCNETSDK_STDXML_COMMAND_PORT_FLAGS,
    HCNETSDK_STDXML_COMMAND_PORT_PREFIX_SIZE,
    HCNETSDK_STDXML_CONFIG,
    HCNETSDK_STDXML_DEFAULT_OUTPUT_BUFFER_SIZE,
    HCNETSDK_STDXML_DEFAULT_STATUS_BUFFER_SIZE,
    HCNETSDK_STDXML_INPUT_FIELD_ORDER,
    HCNETSDK_STDXML_OUTPUT_FIELD_ORDER,
    HCNETSDK_STOP_GET_FILE,
    HCNETSDK_STOP_PLAYBACK,
    HCNETSDK_TCP_HEADER_LENGTH,
    HCNETSDK_TIME_FIELD_ORDER,
    SADP_ACTIVATE_DEVICE,
    SADP_CLEARUP,
    SADP_DEV_NET_PARAM_ANDROID_FIELDS,
    SADP_DEV_NET_PARAM_JNA_FIELD_ORDER,
    SADP_DEV_RET_NET_PARAM_BUFFER_SIZE,
    SADP_DEV_RET_NET_PARAM_FIELD_ORDER,
    SADP_GET_LAST_ERROR,
    SADP_GET_VERSION,
    SADP_MODIFY_DEVICE_NET_PARAM,
    SADP_MODIFY_DEVICE_NET_PARAM_V40,
    SADP_SEND_INQUIRY,
    SADP_SET_LOG_TO_FILE,
    SADP_START_V30,
    SADP_START_V40,
    SADP_STOP,
    EzvizCasDeviceInfo,
    EzvizLanAccessProtocolAbility,
    EzvizLanAudioInputParam,
    EzvizLanAudioOutputVolume,
    EzvizLanCameraParamConfig,
    EzvizLanCompressionConfig,
    EzvizLanCompressionInfoV30,
    EzvizLanDeviceConfigV40,
    EzvizLanDvrConfigSummary,
    EzvizLanEzvizAccessConfig,
    EzvizLanHdConfig,
    EzvizLanHdDiskConfig,
    EzvizLanIpcFrontParameterAbility,
    EzvizLanIpcFrontParameterRange,
    EzvizLanNetConfigV30,
    EzvizLanNetInterfaceConfig,
    EzvizLanNtpConfig,
    EzvizLanPictureConfig,
    EzvizLanRecordConfigV30,
    EzvizLanRecordDayConfig,
    EzvizLanRecordScheduleSegment,
    EzvizLanSdFormatProgress,
    EzvizLanUserConfigV30,
    EzvizLanUserConfigV30Entry,
    EzvizLanVideoPicAbility,
    EzvizLanWifiApInfo,
    EzvizLanWifiConnectStatus,
    EzvizLocalPreviewRequest,
    EzvizLocalReceiverInfo,
    EzvizLocalReceiverInfoEx,
    EzvizLocalSdkClient,
    EzvizPtzCommand,
    HcNetSdkAbility,
    HcNetSdkClientInfo,
    HcNetSdkCloseAlarmRequest,
    HcNetSdkCloseFormatHandleRequest,
    HcNetSdkCommandPortClient,
    HcNetSdkCommandPortControlResponse,
    HcNetSdkCommandPortControlTemplate,
    HcNetSdkCommandPortLoginSession,
    HcNetSdkDeviceAbilityRequest,
    HcNetSdkDvrCommand,
    HcNetSdkDvrConfigRequest,
    HcNetSdkFileCond,
    HcNetSdkFindCloseRequest,
    HcNetSdkFindDataV30,
    HcNetSdkFindFileRequest,
    HcNetSdkFindNextFileRequest,
    HcNetSdkFormatDiskRequest,
    HcNetSdkFormatProgressRequest,
    HcNetSdkGetDownloadPosRequest,
    HcNetSdkGetErrorMsgRequest,
    HcNetSdkGetFileByNameRequest,
    HcNetSdkGetFileByTimeRequest,
    HcNetSdkInitRequest,
    HcNetSdkLanEndpoint,
    HcNetSdkLocalCfgType,
    HcNetSdkLogoutRequest,
    HcNetSdkNoArgRequest,
    HcNetSdkPlayBackByTimeRequest,
    HcNetSdkPlaybackCallbackRequest,
    HcNetSdkPlayBackCaptureFileRequest,
    HcNetSdkPlaybackControlCommand,
    HcNetSdkPlayBackControlRequest,
    HcNetSdkPlayBackSecretKeyRequest,
    HcNetSdkPlayCond,
    HcNetSdkPlayDataCallbackRequest,
    HcNetSdkPtzCommand,
    HcNetSdkPtzControlRequest,
    HcNetSdkPtzPresetCommand,
    HcNetSdkPtzPresetRequest,
    HcNetSdkPurePythonClient,
    HcNetSdkRealDataPacket,
    HcNetSdkRealDataType,
    HcNetSdkSetConnectTimeRequest,
    HcNetSdkSetSdkLocalCfgRequest,
    HcNetSdkSetupAlarmParam,
    HcNetSdkSetupAlarmRequest,
    HcNetSdkStdXmlConfigResponse,
    HcNetSdkStopGetFileRequest,
    HcNetSdkStopPlayBackRequest,
    HcNetSdkTime,
    SadpActivateDeviceRequest,
    SadpBatchResult,
    SadpDeviceNetParam,
    SadpDeviceRetNetParam,
    SadpModifyDeviceNetParamRequest,
    SadpModifyDeviceNetParamV40Request,
    SadpNoArgRequest,
    SadpSetLogToFileRequest,
    SadpStartRequest,
    _connect_with_optional_source_address,
    _create_reusable_source_connection,
    _windows_concrete_source_address,
    build_encrypted_ezviz_local_sdk_frame,
    build_ezviz_cas_encrypted_local_sdk_frame,
    build_ezviz_cas_ssl_local_sdk_frame,
    build_ezviz_interleaved_rtp_frame_header,
    build_ezviz_local_preview_request_body,
    build_ezviz_local_sdk_frame,
    build_ezviz_local_sdk_frame_header,
    build_ezviz_local_sdk_ssl_frame,
    build_ezviz_local_stream_setup_request_body,
    build_hcnetsdk_tcp_frame,
    classify_ezviz_local_sdk_body,
    classify_hcnetsdk_real_data_payload,
    classify_hcnetsdk_tcp_payload,
    decrypt_ezviz_local_sdk_body_aes_cbc,
    encrypt_ezviz_local_sdk_body_aes_cbc,
    ezviz_cas_ptz_command,
    ezviz_hcnetsdk_local_ability_parse_request,
    ezviz_hcnetsdk_local_ptz_without_recv_request,
    ezviz_lan_access_protocol_ability,
    ezviz_lan_access_protocol_ability_input,
    ezviz_lan_access_protocol_ability_request,
    ezviz_lan_audio_input_get_config_request,
    ezviz_lan_audio_input_param,
    ezviz_lan_audio_output_volume,
    ezviz_lan_audio_video_compress_info,
    ezviz_lan_audio_video_compress_info_ability_request,
    ezviz_lan_audio_video_compress_info_input,
    ezviz_lan_audio_volume_update_requests,
    ezviz_lan_audioout_volume_get_config_request,
    ezviz_lan_backlight_wdr_get_config_request,
    ezviz_lan_backlight_wdr_update_request,
    ezviz_lan_camera_param_config,
    ezviz_lan_complete_playback_path,
    ezviz_lan_compression_config,
    ezviz_lan_connect_mode_payload,
    ezviz_lan_connect_mode_put_config,
    ezviz_lan_connect_mode_put_request,
    ezviz_lan_day_night_get_config_request,
    ezviz_lan_day_night_update_request,
    ezviz_lan_device_config_v40,
    ezviz_lan_device_config_v40_request,
    ezviz_lan_dvr_config_summary,
    ezviz_lan_ezviz_access_config,
    ezviz_lan_ezviz_access_config_summary,
    ezviz_lan_ezviz_access_get_config_request,
    ezviz_lan_ezviz_access_replacement_domain,
    ezviz_lan_ezviz_access_replacement_domain_request,
    ezviz_lan_ezviz_access_set_domain_request,
    ezviz_lan_hd_config,
    ezviz_lan_hd_config_request,
    ezviz_lan_image_display_param_ability_input,
    ezviz_lan_image_display_param_ability_request,
    ezviz_lan_ipc_front_parameter_ability,
    ezviz_lan_ipc_front_parameter_ability_request,
    ezviz_lan_live_view_params,
    ezviz_lan_local_user_password,
    ezviz_lan_login_candidates,
    ezviz_lan_net_config_and_voice_upload_payload,
    ezviz_lan_net_config_and_voice_upload_put_config,
    ezviz_lan_net_config_and_voice_upload_put_request,
    ezviz_lan_net_config_v30,
    ezviz_lan_net_config_v30_request,
    ezviz_lan_ntp_config,
    ezviz_lan_ntp_get_config_request,
    ezviz_lan_password_store_key,
    ezviz_lan_password_store_name,
    ezviz_lan_pic_config_get_request,
    ezviz_lan_pic_config_update_request,
    ezviz_lan_pic_config_v30_get_request,
    ezviz_lan_picture_config,
    ezviz_lan_play_device_login,
    ezviz_lan_play_device_login_succeeded,
    ezviz_lan_playback_condition,
    ezviz_lan_playback_convert_ability,
    ezviz_lan_playback_file_search_condition,
    ezviz_lan_playback_intent,
    ezviz_lan_playback_video_type,
    ezviz_lan_preview_plan,
    ezviz_lan_ptz_ability,
    ezviz_lan_ptz_ability_input,
    ezviz_lan_ptz_ability_request,
    ezviz_lan_ptz_control_request,
    ezviz_lan_ptz_is_preset_command,
    ezviz_lan_ptz_native_command,
    ezviz_lan_ptz_preset_request,
    ezviz_lan_ptz_request,
    ezviz_lan_record_ability_request,
    ezviz_lan_record_config_v30,
    ezviz_lan_record_config_v30_request,
    ezviz_lan_rn_device_ability_request,
    ezviz_lan_sadp_activate_batch_result,
    ezviz_lan_sadp_edit_net_param_batch_result,
    ezviz_lan_sd_format_close_request,
    ezviz_lan_sd_format_progress_request,
    ezviz_lan_sd_format_progress_result,
    ezviz_lan_sd_format_start_request,
    ezviz_lan_services_switch_get_command_port,
    ezviz_lan_services_switch_get_config,
    ezviz_lan_services_switch_get_request,
    ezviz_lan_services_switch_payload,
    ezviz_lan_services_switch_put_config,
    ezviz_lan_services_switch_put_request,
    ezviz_lan_services_switch_set_command_port,
    ezviz_lan_services_switch_set_config,
    ezviz_lan_services_switch_set_payload,
    ezviz_lan_services_switch_state,
    ezviz_lan_services_switch_state_command_port,
    ezviz_lan_services_switch_succeeded,
    ezviz_lan_services_switch_update_config,
    ezviz_lan_settings_channel_number,
    ezviz_lan_settings_error_clears_password,
    ezviz_lan_settings_error_code,
    ezviz_lan_settings_login_candidates,
    ezviz_lan_settings_login_succeeded,
    ezviz_lan_settings_updates_services_switch,
    ezviz_lan_soft_hardware_ability,
    ezviz_lan_soft_hardware_ability_request,
    ezviz_lan_time_config,
    ezviz_lan_time_get_config_request,
    ezviz_lan_user_config_v30,
    ezviz_lan_user_config_v30_summary,
    ezviz_lan_user_password_get_config_request,
    ezviz_lan_user_password_update_request,
    ezviz_lan_video_coding_get_config_request,
    ezviz_lan_video_coding_update_request,
    ezviz_lan_video_effect_get_config_request,
    ezviz_lan_video_effect_update_request,
    ezviz_lan_video_pic_ability,
    ezviz_lan_video_pic_ability_input,
    ezviz_lan_video_pic_ability_request,
    ezviz_lan_video_qualities,
    ezviz_lan_wifi_ap_info_list,
    ezviz_lan_wifi_ap_info_list_request,
    ezviz_lan_wifi_config_summary,
    ezviz_lan_wifi_connect_status,
    ezviz_lan_wifi_connect_status_request,
    ezviz_lan_wifi_get_config_request,
    ezviz_lan_wifi_set_config_request,
    ezviz_lan_wifi_station_patch,
    ezviz_lan_wifi_work_mode_update_request,
    ezviz_local_sdk_iv,
    ezviz_local_sdk_ssl_iv,
    ezviz_native_video_level,
    hcnetsdk_cleanup_request,
    hcnetsdk_close_alarm_request,
    hcnetsdk_command_candidate_role,
    hcnetsdk_command_port_auth_word,
    hcnetsdk_command_port_control_frame,
    hcnetsdk_command_port_control_template_from_frame,
    hcnetsdk_command_port_execute_template,
    hcnetsdk_command_port_login_proof,
    hcnetsdk_command_port_login_proof_frame,
    hcnetsdk_command_port_login_request_frame,
    hcnetsdk_command_port_password_digest,
    hcnetsdk_command_port_play_login_body_tail_for_today,
    hcnetsdk_command_port_response_payload,
    hcnetsdk_device_ability_command_port_body_tail,
    hcnetsdk_device_ability_command_port_template,
    hcnetsdk_device_ability_request,
    hcnetsdk_device_ability_xml,
    hcnetsdk_dvr_config_command_port_template,
    hcnetsdk_dvr_config_get_request,
    hcnetsdk_dvr_config_set_request,
    hcnetsdk_file_search_condition,
    hcnetsdk_find_close_v30_request,
    hcnetsdk_find_file_v30_request,
    hcnetsdk_find_next_file_status,
    hcnetsdk_find_next_file_v30_request,
    hcnetsdk_get_device_ability_command_port,
    hcnetsdk_get_download_pos_request,
    hcnetsdk_get_dvr_config_command_port,
    hcnetsdk_get_error_msg_request,
    hcnetsdk_get_file_by_name_request,
    hcnetsdk_get_file_by_time_request,
    hcnetsdk_get_last_error_request,
    hcnetsdk_get_sdk_build_version_request,
    hcnetsdk_get_sdk_version_request,
    hcnetsdk_init_request,
    hcnetsdk_logout_v30_request,
    hcnetsdk_playback_by_time_v40_request,
    hcnetsdk_playback_capture_file_request,
    hcnetsdk_playback_condition,
    hcnetsdk_playback_control_v40_request,
    hcnetsdk_ptz_control_command_port_body_tail,
    hcnetsdk_ptz_control_command_port_template,
    hcnetsdk_real_data_type_is_media,
    hcnetsdk_real_play_request,
    hcnetsdk_set_connect_time_request,
    hcnetsdk_set_play_data_callback_request,
    hcnetsdk_set_play_data_callback_v40_request,
    hcnetsdk_set_playback_es_callback_request,
    hcnetsdk_set_playback_response_callback_request,
    hcnetsdk_set_playback_secret_key_request,
    hcnetsdk_set_sdk_local_cfg_request,
    hcnetsdk_setup_alarm_v30_request,
    hcnetsdk_setup_alarm_v41_request,
    hcnetsdk_stdxml_config_command_port_body_tail,
    hcnetsdk_stdxml_config_command_port_from_trace,
    hcnetsdk_stdxml_config_command_port_template,
    hcnetsdk_stdxml_config_request,
    hcnetsdk_stdxml_isapi_command_port,
    hcnetsdk_stdxml_isapi_request,
    hcnetsdk_stdxml_response_json,
    hcnetsdk_stop_get_file_request,
    hcnetsdk_stop_playback_request,
    hcnetsdk_time,
    hcnetsdk_time_from_datetime,
    iter_hcnetsdk_real_data_mpegps,
    iter_hcnetsdk_tcp_frame_shapes,
    parse_ezviz_interleaved_rtp_frame_header,
    parse_ezviz_local_device,
    parse_ezviz_local_sdk_frame,
    parse_ezviz_local_sdk_frame_header,
    parse_ezviz_local_sdk_xml_fields,
    parse_hcnetsdk_command_port_login_session,
    parse_hcnetsdk_semantic_log_line,
    parse_hcnetsdk_tcp_frame,
    parse_hcnetsdk_tcp_frame_header,
    parse_hcnetsdk_tcp_shape_log_line,
    parse_sadp_response,
    read_ezviz_interleaved_rtp_frame,
    read_ezviz_interleaved_rtp_frame_after_prefix,
    read_ezviz_local_sdk_frame,
    read_hcnetsdk_command_port_interleaved_frame_after_prefix,
    read_hcnetsdk_tcp_frame,
    sadp_activate_device_request,
    sadp_clearup_request,
    sadp_device_net_param,
    sadp_get_last_error_request,
    sadp_get_sadp_version_request,
    sadp_modify_device_net_param_request,
    sadp_modify_device_net_param_v40_request,
    sadp_send_inquiry_request,
    sadp_set_log_to_file_request,
    sadp_start_v30_request,
    sadp_start_v40_request,
    sadp_stop_request,
    summarize_hcnetsdk_command_trace,
)

LOCAL_SDK_TEST_KEY = b"1234567890abcdef"
LOCAL_SDK_TEST_IV = b"CAM1234560123456"
LOCAL_SDK_SSL_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
LOCAL_SDK_RESPONSE_TRAILER = b"0" * 32
HCNETSDK_TCP_MIN_PRINTABLE_RATIO = 0.5
HCNETSDK_TCP_LOG_PRINTABLE_RATIO = 0.21
HCNETSDK_TCP_LOG_NULL_RATIO = 0.10
HCNETSDK_TCP_LOG_HIGH_BIT_RATIO = 0.48
HCNETSDK_TCP_TEST_BODY = b"payload"
HCNETSDK_COMMAND_PORT_TEST_SESSION_ID = b"\x12\x34\x56\x78"
HCNETSDK_COMMAND_PORT_TEST_BODY_TAIL = b"\x00\x00\x00\x01"
HCNETSDK_COMMAND_PORT_TEST_TIMEOUT = 3.0
STDXML_EMPTY_BUFFER = b""
STDXML_TEST_REQUEST = b"GET /ISAPI/Test?format=json\r\n"
STDXML_TEST_INPUT_BUFFER = b"body"
STDXML_TEST_OUTPUT = b'{"servicesSwitch":{"web":1}}'
STDXML_TEST_STATUS = b'{"statusCode":1}'
COMMAND_PORT_DEFAULT_TIMEOUT = 10.0
COMMAND_PORT_EMPTY_OUTPUT = b""
COMMAND_PORT_JSON_STATUS_OUTPUT = b'{"statusCode":1}'
COMMAND_PORT_JSON_WITH_XML_MARKER_OUTPUT = b'{"status":"value with < marker"}'
COMMAND_PORT_BASIC_ABILITY_OUTPUT = b"<BasicCapability/>"
COMMAND_PORT_RECORD_ABILITY_OUTPUT = b"<RecordAbility/>"
COMMAND_PORT_HD_CONFIG_OUTPUT = b"\x00\x00\x12\x98"
COMMAND_PORT_EMPTY_BODY_TAIL = b""
COMMAND_PORT_TRACE_BODY_TAIL = b"trace-tail"
DEVICE_ABILITY_EMPTY_BUFFER = b""
EXPECTED_TEST_WIFI_SSID_BYTES = b"Test WiFi"
EXPECTED_EZVIZ_RU_DOMAIN_BYTES = b"api.ezvizru.com"
EXPECTED_PTZ_ABILITY_XML = (
    b'<PTZAbility version="2.0"><channelNO>1</channelNO></PTZAbility>'
)
EXPECTED_AUDIO_VIDEO_COMPRESS_INFO_XML = (
    b"<AudioVideoCompressInfo><VideoChannelNumber>2</VideoChannelNumber>"
    b"</AudioVideoCompressInfo>"
)
EXPECTED_IMAGE_DISPLAY_PARAM_ABILITY_XML = (
    b'<ImageDisplayParamAbility version="2.0"><channelNO>3</channelNO>'
    b"</ImageDisplayParamAbility>"
)
EXPECTED_VIDEO_PIC_ABILITY_XML = (
    b'<VideoPicAbility version="2.0"><channelNO>4</channelNO></VideoPicAbility>'
)
EXPECTED_ACCESS_PROTOCOL_ABILITY_XML = (
    b'<AccessProtocolAbility version="2.0"><channelNO>0xff</channelNO>'
    b"</AccessProtocolAbility>"
)
SADP_TEST_IPV4_ADDRESS = "192.0.2.10"
EXPECTED_SADP_LOG_DIR_BUFFER = b"/tmp/sadp/\x00"
EXPECTED_PLAYBACK_FIND_FILE_NAME = b"record001.mp4"
EXPECTED_PLAYBACK_STREAM_ID = b"stream-id"
EXPECTED_PLAYBACK_CONTROL_IN_BUFFER = b"\x00\x00\x00\x00"
EXPECTED_PLAYBACK_CAPTURE_FILE_NAME = b"/tmp/snap.jpg"
EXPECTED_PLAYBACK_SECRET_KEY = b"playback-secret"
STREAM_SETUP_BODY = b"<Request><Session>1</Session></Request>"


def _record_config_v30_payload() -> bytes:
    payload = bytearray(508)
    payload[0:4] = (508).to_bytes(4, "big")
    payload[4:8] = (1).to_bytes(4, "big")
    payload[8:12] = (1).to_bytes(2, "big") + b"\x02\x00"
    day_3_segment_2 = 36 + (3 * 8 + 2) * 8
    payload[36:44] = bytes([8, 30, 9, 45, 3, 0, 0, 0])
    payload[day_3_segment_2 : day_3_segment_2 + 8] = bytes(
        [22, 0, 23, 30, 4, 0, 0, 0]
    )
    payload[484:488] = (7).to_bytes(4, "big")
    payload[488:492] = (5).to_bytes(4, "big")
    payload[492:496] = (30).to_bytes(4, "big")
    payload[496:500] = bytes([1, 1, 0, 1])
    payload[500:502] = (15).to_bytes(2, "big")
    payload[502:504] = bytes([1, 2])
    return bytes(payload)


def _net_config_v30_payload() -> bytes:
    payload = bytearray(492)
    payload[0:4] = (492).to_bytes(4, "big")
    # Published fixtures are synthetic; never record the PPPoE tail from a device.
    payload[4:8] = bytes((10, 2, 0, 192))
    payload[28:32] = bytes((0, 255, 255, 255))
    payload[52:56] = (1).to_bytes(4, "big")
    payload[56:58] = (8000).to_bytes(2, "big")
    payload[58:60] = (1500).to_bytes(2, "big")
    payload[60:66] = bytes.fromhex("001122334455")
    payload[68:72] = bytes((20, 100, 51, 198))
    payload[92:96] = bytes((0, 0, 255, 255))
    payload[116:120] = (2).to_bytes(4, "big")
    payload[120:122] = (9000).to_bytes(2, "big")
    payload[122:124] = (1400).to_bytes(2, "big")
    payload[124:130] = bytes.fromhex("aabbccddeeff")
    payload[180:184] = bytes((10, 113, 0, 203))
    payload[208:210] = (7300).to_bytes(2, "big")
    payload[268:280] = b"203.0.113.11"
    payload[340:344] = bytes((1, 0, 0, 239))
    payload[364:368] = bytes((1, 2, 0, 192))
    payload[420:428] = b"EXCLUDED"
    return bytes(payload)


def _compression_info_v30_payload(**overrides: int) -> bytes:
    fields = {
        "stream_type": 3,
        "resolution": 27,
        "bitrate_type": 0,
        "picture_quality": 2,
        "video_bitrate": 23,
        "video_frame_rate": 14,
        "i_frame_interval": 60,
        "interval_bp_frame": 2,
        "reserved1": 0,
        "video_encoding_type": 1,
        "audio_encoding_type": 7,
        "video_encoding_complexity": 9,
        "svc_enabled": 0,
        "format_type": 0,
        "audio_bitrate": 0,
        "stream_smoothing": 0,
        "audio_sampling_rate": 0,
        "smart_codec": 0,
        "depth_map_enabled": 0,
        "average_video_bitrate": 0,
    } | overrides
    return (
        bytes(
            [
                fields["stream_type"],
                fields["resolution"],
                fields["bitrate_type"],
                fields["picture_quality"],
            ]
        )
        + fields["video_bitrate"].to_bytes(4, "big")
        + fields["video_frame_rate"].to_bytes(4, "big")
        + fields["i_frame_interval"].to_bytes(2, "big")
        + bytes(
            [
                fields["interval_bp_frame"],
                fields["reserved1"],
                fields["video_encoding_type"],
                fields["audio_encoding_type"],
                fields["video_encoding_complexity"],
                fields["svc_enabled"],
                fields["format_type"],
                fields["audio_bitrate"],
                fields["stream_smoothing"],
                fields["audio_sampling_rate"],
                fields["smart_codec"],
                fields["depth_map_enabled"],
            ]
        )
        + fields["average_video_bitrate"].to_bytes(2, "big")
    )


def _compression_config_v30_payload() -> bytes:
    return (
        (116).to_bytes(4, "big")
        + _compression_info_v30_payload()
        + _compression_info_v30_payload(
            stream_type=4,
            resolution=28,
            video_bitrate=24,
            video_frame_rate=12,
            i_frame_interval=45,
            video_encoding_type=2,
            audio_encoding_type=3,
            average_video_bitrate=21,
        )
        + _compression_info_v30_payload(
            stream_type=5,
            resolution=29,
            video_bitrate=25,
            video_frame_rate=10,
            i_frame_interval=30,
            video_encoding_type=3,
            audio_encoding_type=4,
            smart_codec=1,
        )
        + _compression_info_v30_payload(
            stream_type=6,
            resolution=30,
            video_bitrate=26,
            video_frame_rate=8,
            i_frame_interval=15,
            video_encoding_type=4,
            audio_encoding_type=5,
            depth_map_enabled=1,
        )
    )


def _picture_config_v40_payload(channel_name: bytes = b"EZVIZ") -> bytes:
    payload = bytearray(1968)
    payload[0:4] = (1968).to_bytes(4, "big")
    payload[4:36] = channel_name.ljust(32, b"\x00")
    payload[36:40] = (1).to_bytes(4, "big")
    payload[40:44] = bytes([51, 52, 53, 54])
    payload[104:108] = (1).to_bytes(4, "big")
    payload[108:110] = (32).to_bytes(2, "big")
    payload[110:112] = (48).to_bytes(2, "big")
    payload[112:116] = (0).to_bytes(4, "big")
    payload[148:152] = (1).to_bytes(4, "big")
    payload[152:154] = (16).to_bytes(2, "big")
    payload[154:156] = (24).to_bytes(2, "big")
    payload[156:164] = bytes([2, 1, 3, 1, 4, 5, 6, 1])
    return bytes(payload)


def _packed_picture_payload(channel_name: bytes) -> bytes:
    payload = bytearray(1968)
    payload[:4] = len(payload).to_bytes(4, "big")
    payload[4:36] = channel_name.ljust(32, b"\x00")
    payload[0x78C:0x790] = (1).to_bytes(4, "big")
    return bytes(payload)


def _ezviz_access_config_payload() -> bytes:
    payload = bytearray(516)
    payload[0:4] = (516).to_bytes(4, "big")
    payload[4] = 1
    payload[5] = 2
    payload[6] = 1
    payload[7:71] = b"dev.ezvizlife.com".ljust(64, b"\x00")
    payload[72:104] = b"\x01" * 32
    payload[104] = 3
    return bytes(payload)


def _user_config_v30_payload() -> bytes:
    user_count = 2
    entry_size = 792
    payload = bytearray(4 + user_count * entry_size)
    payload[0:4] = len(payload).to_bytes(4, "big")
    entry = memoryview(payload)[4 : 4 + entry_size]
    entry[0:32] = b"admin".ljust(32, b"\x00")
    entry[32:48] = b"fixture-pass".ljust(16, b"\x00")
    entry[48] = 1
    entry[51] = 1
    entry[80] = 1
    entry[112] = 1
    entry[176] = 1
    entry[240] = 1
    entry[304] = 1
    entry[368] = 1
    entry[432] = 1
    entry[496] = 1
    entry[560] = 1
    entry[624:640] = b"192.0.2.50\x00".ljust(16, b"\x00")
    entry[640:768] = b"2001:db8::50\x00".ljust(128, b"\x00")
    entry[768:774] = b"\x02\x00\x00\x00\x00\x50"
    entry[774] = 3
    entry[775:792] = b"reserved".ljust(17, b"\x00")
    return bytes(payload)


def _shifted_size_word_payload(raw: bytes) -> bytes:
    size = len(raw)
    assert 0 < size <= 0xFFFF
    return size.to_bytes(2, "big") + b"\x00\x00" + raw[4:]


EXPECTED_PREVIEW_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<Request>\n"
    b"\t<OperationCode>op&amp;code</OperationCode>\n"
    b"\t<Channel>1</Channel>\n"
    b"\t<ReceiverInfo>receiver&lt;info&gt;</ReceiverInfo>\n"
    b"\t<IsEncrypt>TRUE</IsEncrypt>\n"
    b"\t<ReceiverInfoEx>receiver-ex</ReceiverInfoEx>\n"
    b"\t<Authentication>auth</Authentication>\n"
    b"\t<Uuid>uuid</Uuid>\n"
    b"\t<Timestamp>123456</Timestamp>\n"
    b"</Request>\n"
)
EXPECTED_PREVIEW_PUBLIC_KEY_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<Request>\n"
    b"\t<OperationCode>op</OperationCode>\n"
    b"\t<Channel>1</Channel>\n"
    b"\t<ReceiverInfo>receiver</ReceiverInfo>\n"
    b"\t<IsEncrypt>TRUE</IsEncrypt>\n"
    b"\t<ReceiverInfoEx>receiver-ex</ReceiverInfoEx>\n"
    b"\t<Uuid>uuid</Uuid>\n"
    b"\t<Timestamp>123456</Timestamp>\n"
    b"\t<PublicKey>MFkwEwYH&lt;key&gt;</PublicKey>\n"
    b"</Request>\n"
)
EXPECTED_STRUCTURED_PREVIEW_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<Request>\n"
    b"\t<OperationCode>op</OperationCode>\n"
    b"\t<Channel>1</Channel>\n"
    b"\t<Identifier>ident</Identifier>\n"
    b"\t<ReceiverInfo>\n"
        b"\t\t<NatAddress>192.0.2.10</NatAddress>\n"
    b"\t\t<NatPort>9010</NatPort>\n"
    b"\t\t<UPnPAddress></UPnPAddress>\n"
    b"\t\t<UPnPPort>0</UPnPPort>\n"
        b"\t\t<InnerAddress>192.0.2.20</InnerAddress>\n"
    b"\t\t<InnerPort>9020</InnerPort>\n"
    b"\t\t<StreamType>MAIN</StreamType>\n"
    b"\t</ReceiverInfo>\n"
    b"\t<IsEncrypt>TRUE</IsEncrypt>\n"
    b"\t<Udt>1</Udt>\n"
    b"\t<Nat>2</Nat>\n"
    b"\t<PortGuessType>5</PortGuessType>\n"
    b"\t<Timeout>30</Timeout>\n"
    b"\t<HeartbeatInterval>10</HeartbeatInterval>\n"
    b"\t<ReceiverInfoEx>receiver-ex</ReceiverInfoEx>\n"
    b"</Request>\n"
)
EXPECTED_STRUCTURED_PREVIEW_EX_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<Request>\n"
    b"\t<OperationCode>op</OperationCode>\n"
    b"\t<Channel>1</Channel>\n"
    b"\t<ReceiverInfo>receiver</ReceiverInfo>\n"
    b"\t<IsEncrypt>TRUE</IsEncrypt>\n"
    b"\t<ReceiverInfoEx>\n"
    b"\t\t<Authentication>\n"
    b"\t\t\t<Uuid>uuid</Uuid>\n"
    b"\t\t\t<Timestamp>123456</Timestamp>\n"
    b"\t\t</Authentication>\n"
    b"\t</ReceiverInfoEx>\n"
    b"</Request>\n"
)
EXPECTED_STREAM_SETUP_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<Request>\n"
    b"\t<Session>1</Session>\n"
    b"\t<Rate>0</Rate>\n"
    b"\t<Mode>1</Mode>\n"
    b"</Request>\n"
)


def test_lan_endpoint_from_connection_uses_ezviz_ports() -> None:
    endpoint = HcNetSdkLanEndpoint.from_connection(
        "CAM123",
        {
            "localIp": " 192.0.2.10 ",
            "localCmdPort": "9010",
            "localStreamPort": 9020,
            "netIp": "203.0.113.10",
            "netCmdPort": 8010,
            "netStreamPort": 9030,
            "localRtspPort": 0,
        },
    )

    assert endpoint.serial == "CAM123"
    assert endpoint.host == "192.0.2.10"
    assert endpoint.net_host == "203.0.113.10"
    assert endpoint.command_port == 9010
    assert endpoint.net_command_port == 8010
    assert endpoint.stream_port == 9020
    assert endpoint.net_stream_port == 9030
    assert endpoint.rtsp_port == HCNETSDK_DEFAULT_RTSP_PORT
    assert endpoint.sdk_tls_port == HCNETSDK_DEFAULT_TLS_PORT


def test_lan_endpoint_from_connection_defaults_command_port() -> None:
    endpoint = HcNetSdkLanEndpoint.from_connection(
        "CAM123",
        {"localIp": "192.0.2.10"},
    )

    assert endpoint.command_port == HCNETSDK_DEFAULT_SERVER_PORT


def test_lan_endpoint_requires_local_ip() -> None:
    with pytest.raises(PyEzvizError, match="localIp"):
        HcNetSdkLanEndpoint.from_connection("CAM123", {"localCmdPort": 9010})


def test_parse_sadp_response_extracts_common_fields() -> None:
    info = parse_sadp_response(
        b"\x00\x00<ProbeMatch>"
        b"<DeviceSN>CAM123456</DeviceSN>"
        b"<IPv4Address>192.0.2.10</IPv4Address>"
        b"<CommandPort>9010</CommandPort>"
        b"</ProbeMatch>\x00"
    )

    assert info.serial == "CAM123456"
    assert info.ipv4_address == "192.0.2.10"
    assert info.command_port == 9010


def test_parse_sadp_response_rejects_non_xml() -> None:
    with pytest.raises(PyEzvizError, match="XML"):
        parse_sadp_response(b"not xml")


def test_sadp_activation_request_shape_matches_rn_batch_activation() -> None:
    request = sadp_activate_device_request(" CAM123456 ", "secret")

    assert SADP_ACTIVATE_DEVICE == "SADP_ActivateDevice"
    assert SADP_GET_LAST_ERROR == "SADP_GetLastError"
    assert request == SadpActivateDeviceRequest(
        serial=" CAM123456 ",
        password="secret",
    )
    assert request.to_native_args_hint() == {
        "api": SADP_ACTIVATE_DEVICE,
        "serial": "CAM123456",
        "password": "<password>",
        "passwordLength": 6,
        "lastErrorApi": SADP_GET_LAST_ERROR,
    }
    assert request.to_native_args_hint(include_password=True)["password"] == "secret"

    with pytest.raises(PyEzvizError, match="serial"):
        sadp_activate_device_request(" ", "secret").to_native_args_hint()
    with pytest.raises(PyEzvizError, match="password"):
        sadp_activate_device_request("CAM123456", "").to_native_args_hint()


def test_sadp_network_param_request_shape_matches_rn_batch_edit() -> None:
    net_param = sadp_device_net_param(
        ipv4_address=SADP_TEST_IPV4_ADDRESS,
        ipv4_subnet_mask="255.255.255.0",
        ipv4_gateway="192.0.2.1",
        dhcp_enabled=True,
        http_port=80,
        command_port=8000,
        ipv6_mask_len=64,
    )
    request = sadp_modify_device_net_param_request(
        "00:11:22:33:44:55",
        "secret",
        net_param,
    )

    assert SADP_MODIFY_DEVICE_NET_PARAM == "SADP_ModifyDeviceNetParam"
    assert SADP_DEV_NET_PARAM_ANDROID_FIELDS == (
        "szIPv4Address",
        "szIPv4SubnetMask",
        "szIPv4Gateway",
        "szIPv6Address",
        "szIPv6Gateway",
        "byDhcpEnabled",
        "byIPv6MaskLen",
        "wHttpPort",
        "wPort",
        "byRes",
    )
    assert SADP_DEV_NET_PARAM_JNA_FIELD_ORDER == (
        "szIPv4Address",
        "szIPv4SubNetMask",
        "szIPv4Gateway",
        "szIPv6Address",
        "szIPv6Gateway",
        "wPort",
        "byIPv6MaskLen",
        "byDhcpEnable",
        "wHttpPort",
        "dwSDKOverTLSPort",
        "byRes",
    )
    assert net_param == SadpDeviceNetParam(
        ipv4_address=SADP_TEST_IPV4_ADDRESS,
        ipv4_subnet_mask="255.255.255.0",
        ipv4_gateway="192.0.2.1",
        dhcp_enabled=True,
        http_port=80,
        command_port=8000,
        ipv6_mask_len=64,
    )
    assert net_param.to_native_dict() == {
        "structure": "SADP_DEV_NET_PARAM",
        "androidFields": SADP_DEV_NET_PARAM_ANDROID_FIELDS,
        "jnaFieldOrder": SADP_DEV_NET_PARAM_JNA_FIELD_ORDER,
        "szIPv4Address": SADP_TEST_IPV4_ADDRESS,
        "szIPv4SubnetMask": "255.255.255.0",
        "szIPv4Gateway": "192.0.2.1",
        "szIPv6Address": "",
        "szIPv6Gateway": "",
        "byDhcpEnabled": 1,
        "byIPv6MaskLen": 64,
        "wHttpPort": 80,
        "wPort": 8000,
    }
    assert net_param.to_native_dict(include_buffers=True)["szIPv4Address"] == (
        SADP_TEST_IPV4_ADDRESS.encode()
    )
    assert request == SadpModifyDeviceNetParamRequest(
        mac="00:11:22:33:44:55",
        password="secret",
        net_param=net_param,
    )
    assert request.to_native_args_hint() == {
        "api": SADP_MODIFY_DEVICE_NET_PARAM,
        "mac": "00:11:22:33:44:55",
        "password": "<password>",
        "passwordLength": 6,
        "netParam": net_param.to_native_dict(),
        "lastErrorApi": SADP_GET_LAST_ERROR,
    }
    assert request.to_native_args_hint(include_password=True)["password"] == "secret"


def test_hcnetsdk_lifecycle_error_and_version_request_shapes() -> None:
    init = hcnetsdk_init_request()
    cleanup = hcnetsdk_cleanup_request()
    connect = hcnetsdk_set_connect_time_request()
    last_error = hcnetsdk_get_last_error_request()
    error_msg = hcnetsdk_get_error_msg_request(23)
    sdk_version = hcnetsdk_get_sdk_version_request()
    sdk_build_version = hcnetsdk_get_sdk_build_version_request()
    logout = hcnetsdk_logout_v30_request(42)

    assert HCNETSDK_INIT == "NET_DVR_Init"
    assert HCNETSDK_CLEANUP == "NET_DVR_Cleanup"
    assert HCNETSDK_SET_CONNECT_TIME == "NET_DVR_SetConnectTime"
    assert HCNETSDK_GET_LAST_ERROR == "NET_DVR_GetLastError"
    assert HCNETSDK_GET_ERROR_MSG == "NET_DVR_GetErrorMsg"
    assert HCNETSDK_GET_SDK_VERSION == "NET_DVR_GetSDKVersion"
    assert HCNETSDK_GET_SDK_BUILD_VERSION == "NET_DVR_GetSDKBuildVersion"
    assert HCNETSDK_LOGIN_V40 == "NET_DVR_Login_V40"
    assert HCNETSDK_LOGOUT_V30 == "NET_DVR_Logout_V30"
    assert HCNETSDK_STDXML_CONFIG == "NET_DVR_STDXMLConfig"
    assert init == HcNetSdkInitRequest()
    assert init.to_native_args_hint() == {
        "api": HCNETSDK_INIT,
        "sPlayCtrlPath": "libPlayCtrl.so",
    }
    assert hcnetsdk_init_request(None).to_native_args_hint() == {
        "api": HCNETSDK_INIT,
        "overload": "android-default-playctrl-library",
    }
    assert cleanup == HcNetSdkNoArgRequest(api=HCNETSDK_CLEANUP)
    assert cleanup.to_native_args_hint() == {"api": HCNETSDK_CLEANUP}
    assert connect == HcNetSdkSetConnectTimeRequest(
        connect_time_ms=5000,
        retry_count=3,
    )
    assert connect.to_native_args_hint() == {
        "api": HCNETSDK_SET_CONNECT_TIME,
        "dwWaitTime": 5000,
        "dwTryTimes": 3,
    }
    assert last_error.to_native_args_hint() == {"api": HCNETSDK_GET_LAST_ERROR}
    assert error_msg == HcNetSdkGetErrorMsgRequest(error_code=23)
    assert error_msg.to_native_args_hint() == {
        "api": HCNETSDK_GET_ERROR_MSG,
        "pErrorNo": "<INT_PTR>",
        "intPointerValue": 23,
    }
    assert sdk_version.to_native_args_hint() == {"api": HCNETSDK_GET_SDK_VERSION}
    assert sdk_build_version.to_native_args_hint() == {
        "api": HCNETSDK_GET_SDK_BUILD_VERSION,
    }
    assert logout == HcNetSdkLogoutRequest(login_id=42)
    assert logout.to_native_args_hint() == {
        "api": HCNETSDK_LOGOUT_V30,
        "lUserID": 42,
    }

    with pytest.raises(PyEzvizError, match="library name"):
        hcnetsdk_init_request("\x00").to_native_args_hint()
    with pytest.raises(PyEzvizError, match="connect time"):
        hcnetsdk_set_connect_time_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="retry count"):
        hcnetsdk_set_connect_time_request(retry_count=-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="error code"):
        hcnetsdk_get_error_msg_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="successful login"):
        hcnetsdk_logout_v30_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="unsupported"):
        HcNetSdkNoArgRequest(api=HCNETSDK_INIT).to_native_args_hint()


def test_hcnetsdk_playback_file_search_shapes_match_apk_surface() -> None:
    start_time = hcnetsdk_time(2026, 6, 20, hour=8, minute=30, second=15)
    stop_time = hcnetsdk_time_from_datetime(datetime(2026, 6, 20, 9, 45, 30))
    condition = ezviz_lan_playback_file_search_condition(
        1,
        start_time,
        stop_time,
    )
    find_request = hcnetsdk_find_file_v30_request(42, condition)
    find_data = HcNetSdkFindDataV30(
        file_name="record001.mp4",
        start_time=start_time,
        stop_time=stop_time,
        file_size=1234,
        card_number="card",
        locked=1,
        file_type=0x1D,
    )
    next_request = hcnetsdk_find_next_file_v30_request(
        1001,
        find_data=find_data,
    )
    close_request = hcnetsdk_find_close_v30_request(1001)

    assert HCNETSDK_FIND_FILE_V30 == "NET_DVR_FindFile_V30"
    assert HCNETSDK_FIND_NEXT_FILE_V30 == "NET_DVR_FindNextFile_V30"
    assert HCNETSDK_FIND_CLOSE_V30 == "NET_DVR_FindClose_V30"
    assert HCNETSDK_FIND_FILE_FAILED == -1
    assert HCNETSDK_PLAYBACK_FILE_TYPE_ALL == 255
    assert HCNETSDK_PLAYBACK_LOCK_STATE_ALL == 255
    assert HCNETSDK_TIME_FIELD_ORDER == (
        "dwYear",
        "dwMonth",
        "dwDay",
        "dwHour",
        "dwMinute",
        "dwSecond",
    )
    assert start_time == HcNetSdkTime(
        year=2026,
        month=6,
        day=20,
        hour=8,
        minute=30,
        second=15,
    )
    assert start_time.to_native_dict() == {
        "structure": "NET_DVR_TIME",
        "fieldOrder": HCNETSDK_TIME_FIELD_ORDER,
        "dwYear": 2026,
        "dwMonth": 6,
        "dwDay": 20,
        "dwHour": 8,
        "dwMinute": 30,
        "dwSecond": 15,
    }
    assert hcnetsdk_file_search_condition(
        1,
        date(2026, 6, 20),
        date(2026, 6, 20),
    ).stop_time == HcNetSdkTime(2026, 6, 20, 23, 59, 59)
    assert condition == HcNetSdkFileCond(
        channel=1,
        start_time=start_time,
        stop_time=stop_time,
    )
    assert condition.to_native_dict() == {
        "structure": "NET_DVR_FILECOND",
        "fieldOrder": HCNETSDK_FILECOND_FIELD_ORDER,
        "lChannel": 1,
        "dwFileType": 255,
        "dwIsLocked": 255,
        "dwUseCardNo": 0,
        "sCardNumber": "",
        "sCardNumberBufferSize": 32,
        "struStartTime": start_time.to_native_dict(),
        "struStopTime": stop_time.to_native_dict(),
    }
    assert find_request == HcNetSdkFindFileRequest(
        login_id=42,
        file_cond=condition,
    )
    assert find_request.to_native_args_hint() == {
        "api": HCNETSDK_FIND_FILE_V30,
        "lUserID": 42,
        "lpFindCond": condition.to_native_dict(),
        "failureHandle": HCNETSDK_FIND_FILE_FAILED,
    }
    assert find_data.to_native_dict() == {
        "structure": "NET_DVR_FINDDATA_V30",
        "fieldOrder": HCNETSDK_FINDDATA_V30_FIELD_ORDER,
        "sFileName": "record001.mp4",
        "sFileNameBufferSize": 100,
        "struStartTime": start_time.to_native_dict(),
        "struStopTime": stop_time.to_native_dict(),
        "dwFileSize": 1234,
        "sCardNum": "card",
        "sCardNumBufferSize": 32,
        "byLocked": 1,
        "byFileType": 29,
        "byResLength": 2,
    }
    assert find_data.to_native_dict(include_buffers=True)["sFileName"] == (
        EXPECTED_PLAYBACK_FIND_FILE_NAME
    )
    assert next_request == HcNetSdkFindNextFileRequest(
        find_handle=1001,
        find_data=find_data,
    )
    assert next_request.to_native_args_hint() == {
        "api": HCNETSDK_FIND_NEXT_FILE_V30,
        "lFindHandle": 1001,
        "lpFindData": find_data.to_native_dict(),
    }
    assert close_request == HcNetSdkFindCloseRequest(find_handle=1001)
    assert close_request.to_native_args_hint() == {
        "api": HCNETSDK_FIND_CLOSE_V30,
        "lFindHandle": 1001,
    }

    with pytest.raises(PyEzvizError, match="month"):
        HcNetSdkTime(2026, 13, 20).to_native_dict()
    with pytest.raises(PyEzvizError, match="channel"):
        hcnetsdk_file_search_condition(-1, start_time, stop_time).to_native_dict()
    with pytest.raises(PyEzvizError, match="successful login"):
        hcnetsdk_find_file_v30_request(-1, condition).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="find handle"):
        hcnetsdk_find_next_file_v30_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="find handle"):
        hcnetsdk_find_close_v30_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="file name"):
        HcNetSdkFindDataV30(file_name=b"x" * 101).to_native_dict()
    with pytest.raises(PyEzvizError, match="one byte"):
        HcNetSdkFindDataV30(file_type=300).to_native_dict()


def test_hcnetsdk_find_next_status_and_playback_type_mapping() -> None:
    assert HCNETSDK_FIND_NEXT_FILE_SUCCESS == 1000
    assert HCNETSDK_FIND_NEXT_FILE_NO_FILE == 1001
    assert HCNETSDK_FIND_NEXT_FILE_IS_FINDING == 1002
    assert HCNETSDK_FIND_NEXT_FILE_NO_MORE_FILE == 1003
    assert HCNETSDK_FIND_NEXT_FILE_EXCEPTION == 1004
    assert hcnetsdk_find_next_file_status(1000) == "file"
    assert hcnetsdk_find_next_file_status(1001) == "no_file"
    assert hcnetsdk_find_next_file_status(1002) == "finding"
    assert hcnetsdk_find_next_file_status(1003) == "no_more_file"
    assert hcnetsdk_find_next_file_status(1004) == "exception"
    assert hcnetsdk_find_next_file_status(42) == "unknown"
    assert EZVIZ_LAN_PLAYBACK_VIDEO_TYPE_MAP == {
        0x00: 1,
        0x1D: 8,
        0x20: 9,
        0x21: 10,
    }
    assert ezviz_lan_playback_video_type(0x00) == 1
    assert ezviz_lan_playback_video_type(0x1D) == 8
    assert ezviz_lan_playback_video_type(0x20) == 9
    assert ezviz_lan_playback_video_type(0x21) == 10
    assert ezviz_lan_playback_video_type(0x7F) == 0


def test_hcnetsdk_playback_by_time_control_and_stop_shapes() -> None:
    start_time = hcnetsdk_time(2026, 6, 20, hour=10, minute=15, second=30)
    stop_time = hcnetsdk_time(2026, 6, 20, hour=10, minute=20, second=30)
    condition = ezviz_lan_playback_condition(
        1,
        start_time,
        stop_time,
        stream_type=1,
    )
    generic_condition = hcnetsdk_playback_condition(
        2,
        date(2026, 6, 20),
        date(2026, 6, 20),
        draw_frame=1,
        stream_type=2,
        stream_id=EXPECTED_PLAYBACK_STREAM_ID,
    )
    playback = hcnetsdk_playback_by_time_v40_request(42, condition)
    control = hcnetsdk_playback_control_v40_request(
        1001,
        HcNetSdkPlaybackControlCommand.SET_TRANS_TYPE,
        in_buffer=EXPECTED_PLAYBACK_CONTROL_IN_BUFFER,
        out_buffer_size=4,
    )
    stop = hcnetsdk_stop_playback_request(1001)
    capture = hcnetsdk_playback_capture_file_request(1001, "/tmp/snap.jpg")

    assert HCNETSDK_PLAYBACK_BY_TIME_V40 == "NET_DVR_PlayBackByTime_V40"
    assert HCNETSDK_PLAYBACK_CONTROL_V40 == "NET_DVR_PlayBackControl_V40"
    assert HCNETSDK_STOP_PLAYBACK == "NET_DVR_StopPlayBack"
    assert HCNETSDK_PLAYBACK_CAPTURE_FILE == "NET_DVR_PlayBackCaptureFile"
    assert HCNETSDK_PLAYBACK_FAILED == -1
    assert HcNetSdkPlaybackControlCommand.START == HCNETSDK_PLAYSTART == 1
    assert HcNetSdkPlaybackControlCommand.PAUSE == HCNETSDK_PLAYPAUSE == 3
    assert HcNetSdkPlaybackControlCommand.RESTART == HCNETSDK_PLAYRESTART == 4
    assert HcNetSdkPlaybackControlCommand.FAST == HCNETSDK_PLAYFAST == 5
    assert HcNetSdkPlaybackControlCommand.SLOW == HCNETSDK_PLAYSLOW == 6
    assert (
        HcNetSdkPlaybackControlCommand.START_AUDIO
        == HCNETSDK_PLAYSTARTAUDIO
        == 9
    )
    assert (
        HcNetSdkPlaybackControlCommand.STOP_AUDIO
        == HCNETSDK_PLAYSTOPAUDIO
        == 10
    )
    assert (
        HcNetSdkPlaybackControlCommand.AUDIO_VOLUME
        == HCNETSDK_PLAYAUDIOVOLUME
        == 11
    )
    assert (
        HcNetSdkPlaybackControlCommand.SET_TRANS_TYPE
        == HCNETSDK_SET_TRANS_TYPE
        == 32
    )
    assert HcNetSdkPlaybackControlCommand.PLAY_CONVERT == HCNETSDK_PLAY_CONVERT == 33
    assert condition == HcNetSdkPlayCond(
        channel=1,
        start_time=start_time,
        stop_time=stop_time,
        stream_type=1,
    )
    assert condition.to_native_dict() == {
        "structure": "NET_DVR_PLAYCOND",
        "fieldOrder": HCNETSDK_PLAYCOND_FIELD_ORDER,
        "dwChannel": 1,
        "struStartTime": start_time.to_native_dict(),
        "struStopTime": stop_time.to_native_dict(),
        "byDrawFrame": 0,
        "byStreamType": 1,
        "byStreamID": "",
        "byStreamIDBufferSize": 32,
        "byResLength": 30,
    }
    assert generic_condition.stop_time == HcNetSdkTime(2026, 6, 20, 23, 59, 59)
    assert generic_condition.to_native_dict()["byStreamID"] == "stream-id"
    assert generic_condition.to_native_dict(include_buffers=True)["byStreamID"] == (
        EXPECTED_PLAYBACK_STREAM_ID
    )
    assert playback == HcNetSdkPlayBackByTimeRequest(
        login_id=42,
        play_cond=condition,
    )
    assert playback.to_native_args_hint() == {
        "api": HCNETSDK_PLAYBACK_BY_TIME_V40,
        "lUserID": 42,
        "lpPlayCond": condition.to_native_dict(),
        "failureHandle": HCNETSDK_PLAYBACK_FAILED,
    }
    assert control == HcNetSdkPlayBackControlRequest(
        play_handle=1001,
        command=HcNetSdkPlaybackControlCommand.SET_TRANS_TYPE,
        in_buffer=EXPECTED_PLAYBACK_CONTROL_IN_BUFFER,
        out_buffer_size=4,
    )
    assert control.to_native_args_hint() == {
        "api": HCNETSDK_PLAYBACK_CONTROL_V40,
        "lPlayHandle": 1001,
        "dwControlCode": 32,
        "lpInBuffer": "<input-buffer>",
        "dwInLen": 4,
        "lpOutBuffer": "<output-buffer>",
        "dwOutLen": 4,
        "lpOutLen": "<DWORD_PTR>",
    }
    assert control.to_native_args_hint(include_buffers=True)["lpInBuffer"] == (
        EXPECTED_PLAYBACK_CONTROL_IN_BUFFER
    )
    assert stop == HcNetSdkStopPlayBackRequest(play_handle=1001)
    assert stop.to_native_args_hint() == {
        "api": HCNETSDK_STOP_PLAYBACK,
        "lPlayHandle": 1001,
    }
    assert capture == HcNetSdkPlayBackCaptureFileRequest(
        play_handle=1001,
        saved_file_name="/tmp/snap.jpg",
    )
    assert capture.to_native_args_hint() == {
        "api": HCNETSDK_PLAYBACK_CAPTURE_FILE,
        "lPlayHandle": 1001,
        "sFileName": "/tmp/snap.jpg",
    }
    assert capture.to_native_args_hint(include_buffers=True)["sFileName"] == (
        EXPECTED_PLAYBACK_CAPTURE_FILE_NAME
    )

    with pytest.raises(PyEzvizError, match="stream id"):
        hcnetsdk_playback_condition(
            1,
            start_time,
            stop_time,
            stream_id=b"x" * 33,
        ).to_native_dict()
    with pytest.raises(PyEzvizError, match="successful login"):
        hcnetsdk_playback_by_time_v40_request(-1, condition).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="playback handle"):
        hcnetsdk_playback_control_v40_request(-1, 1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="output size"):
        hcnetsdk_playback_control_v40_request(
            1,
            1,
            out_buffer_size=-1,
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="NUL"):
        hcnetsdk_playback_capture_file_request(1, "bad\x00path").to_native_args_hint()


def test_hcnetsdk_playback_callback_and_secret_key_shapes() -> None:
    callback = hcnetsdk_set_play_data_callback_request(
        1001,
        callback="play_cb",
        user_data=7,
    )
    callback_v40 = hcnetsdk_set_play_data_callback_v40_request(
        1001,
        callback="play_cb_v40",
        user_data="ctx",
    )
    response_callback = hcnetsdk_set_playback_response_callback_request(1001)
    es_callback = hcnetsdk_set_playback_es_callback_request(
        1001,
        callback="es_cb",
    )
    secret_key = hcnetsdk_set_playback_secret_key_request(
        1001,
        EXPECTED_PLAYBACK_SECRET_KEY,
    )

    assert HCNETSDK_SET_PLAY_DATA_CALLBACK == "NET_DVR_SetPlayDataCallBack"
    assert HCNETSDK_SET_PLAY_DATA_CALLBACK_V40 == "NET_DVR_SetPlayDataCallBack_V40"
    assert (
        HCNETSDK_SET_PLAYBACK_RESPONSE_CALLBACK
        == "NET_DVR_SetPlaybackResponseCallBack"
    )
    assert HCNETSDK_SET_PLAYBACK_ES_CALLBACK == "NET_DVR_SetPlayBackESCallBack"
    assert HCNETSDK_SET_PLAYBACK_SECRET_KEY == "NET_DVR_SetPlayBackSecretKey"
    assert HCNETSDK_SECRET_KEY_TYPE_AES == 1
    assert callback == HcNetSdkPlayDataCallbackRequest(
        play_handle=1001,
        callback="play_cb",
        user_data=7,
    )
    assert callback.to_native_args_hint() == {
        "api": HCNETSDK_SET_PLAY_DATA_CALLBACK,
        "lPlayHandle": 1001,
        "fPlayDataCallBack": "play_cb",
        "dwUser": 7,
        "callbackSignature": (
            "void(int playHandle, uint dataType, byte* buffer, "
            "uint length, uint user)"
        ),
    }
    assert callback_v40 == HcNetSdkPlayDataCallbackRequest(
        play_handle=1001,
        callback="play_cb_v40",
        user_data="ctx",
        api=HCNETSDK_SET_PLAY_DATA_CALLBACK_V40,
    )
    assert callback_v40.is_v40 is True
    assert callback_v40.to_native_args_hint() == {
        "api": HCNETSDK_SET_PLAY_DATA_CALLBACK_V40,
        "lPlayHandle": 1001,
        "fPlayDataCallBack_V40": "play_cb_v40",
        "pUser": "ctx",
        "callbackSignature": (
            "void(int playHandle, int dataType, byte* buffer, "
            "uint length, void* user)"
        ),
    }
    assert response_callback == HcNetSdkPlaybackCallbackRequest(
        play_handle=1001,
    )
    assert response_callback.to_native_args_hint() == {
        "api": HCNETSDK_SET_PLAYBACK_RESPONSE_CALLBACK,
        "lPlayHandle": 1001,
        "fPlaybackResponseCallBack": "<PlaybackResponseCallBack>",
        "pUser": None,
    }
    assert es_callback == HcNetSdkPlaybackCallbackRequest(
        play_handle=1001,
        callback="es_cb",
        api=HCNETSDK_SET_PLAYBACK_ES_CALLBACK,
    )
    assert es_callback.to_native_args_hint() == {
        "api": HCNETSDK_SET_PLAYBACK_ES_CALLBACK,
        "lPlayHandle": 1001,
        "fPlayBackESCallBack": "es_cb",
        "pUser": None,
    }
    assert secret_key == HcNetSdkPlayBackSecretKeyRequest(
        play_handle=1001,
        secret_key=EXPECTED_PLAYBACK_SECRET_KEY,
    )
    assert secret_key.to_native_args_hint() == {
        "api": HCNETSDK_SET_PLAYBACK_SECRET_KEY,
        "lPlayHandle": 1001,
        "dwSecretKeyType": HCNETSDK_SECRET_KEY_TYPE_AES,
        "pSecretKey": "<secret-key>",
        "dwSecretKeyLen": len(EXPECTED_PLAYBACK_SECRET_KEY),
    }
    assert secret_key.to_native_args_hint(include_secret=True)["pSecretKey"] == (
        EXPECTED_PLAYBACK_SECRET_KEY
    )

    with pytest.raises(PyEzvizError, match="playback handle"):
        hcnetsdk_set_play_data_callback_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="playback handle"):
        hcnetsdk_set_playback_response_callback_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="secret-key type"):
        hcnetsdk_set_playback_secret_key_request(
            1001,
            EXPECTED_PLAYBACK_SECRET_KEY,
            secret_key_type=-1,
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="cannot be empty"):
        hcnetsdk_set_playback_secret_key_request(1001, b"").to_native_args_hint()
    with pytest.raises(PyEzvizError, match="unsupported"):
        HcNetSdkPlayDataCallbackRequest(1001, api="bad").to_native_args_hint()
    with pytest.raises(PyEzvizError, match="unsupported"):
        HcNetSdkPlaybackCallbackRequest(1001, api="bad").to_native_args_hint()


def test_hcnetsdk_playback_download_request_shapes() -> None:
    start_time = hcnetsdk_time(2026, 6, 20, hour=11, minute=0)
    stop_time = hcnetsdk_time(2026, 6, 20, hour=11, minute=5)
    name_download = hcnetsdk_get_file_by_name_request(
        42,
        "record001.mp4",
        "/tmp/record001.mp4",
    )
    time_download = hcnetsdk_get_file_by_time_request(
        42,
        1,
        start_time,
        stop_time,
        "/tmp/time.mp4",
    )
    stop_download = hcnetsdk_stop_get_file_request(2002)
    progress = hcnetsdk_get_download_pos_request(2002)

    assert HCNETSDK_GET_FILE_BY_NAME == "NET_DVR_GetFileByName"
    assert HCNETSDK_GET_FILE_BY_TIME == "NET_DVR_GetFileByTime"
    assert HCNETSDK_STOP_GET_FILE == "NET_DVR_StopGetFile"
    assert HCNETSDK_GET_DOWNLOAD_POS == "NET_DVR_GetDownloadPos"
    assert HCNETSDK_GET_FILE_FAILED == -1
    assert name_download == HcNetSdkGetFileByNameRequest(
        login_id=42,
        dvr_file_name="record001.mp4",
        saved_file_name="/tmp/record001.mp4",
    )
    assert name_download.to_native_args_hint() == {
        "api": HCNETSDK_GET_FILE_BY_NAME,
        "lUserID": 42,
        "sDVRFileName": "record001.mp4",
        "sSavedFileName": "/tmp/record001.mp4",
        "failureHandle": HCNETSDK_GET_FILE_FAILED,
    }
    assert name_download.to_native_args_hint(include_buffers=True)[
        "sDVRFileName"
    ] == EXPECTED_PLAYBACK_FIND_FILE_NAME
    assert time_download == HcNetSdkGetFileByTimeRequest(
        login_id=42,
        channel=1,
        start_time=start_time,
        stop_time=stop_time,
        saved_file_name="/tmp/time.mp4",
    )
    assert time_download.to_native_args_hint() == {
        "api": HCNETSDK_GET_FILE_BY_TIME,
        "lUserID": 42,
        "lChannel": 1,
        "lpStartTime": start_time.to_native_dict(),
        "lpStopTime": stop_time.to_native_dict(),
        "sSavedFileName": "/tmp/time.mp4",
        "failureHandle": HCNETSDK_GET_FILE_FAILED,
    }
    assert hcnetsdk_get_file_by_time_request(
        42,
        1,
        date(2026, 6, 20),
        date(2026, 6, 20),
        "/tmp/day.mp4",
    ).stop_time == HcNetSdkTime(2026, 6, 20, 23, 59, 59)
    assert stop_download == HcNetSdkStopGetFileRequest(file_handle=2002)
    assert stop_download.to_native_args_hint() == {
        "api": HCNETSDK_STOP_GET_FILE,
        "lFileHandle": 2002,
    }
    assert progress == HcNetSdkGetDownloadPosRequest(file_handle=2002)
    assert progress.to_native_args_hint() == {
        "api": HCNETSDK_GET_DOWNLOAD_POS,
        "lFileHandle": 2002,
    }

    with pytest.raises(PyEzvizError, match="successful login"):
        hcnetsdk_get_file_by_name_request(
            -1,
            "record001.mp4",
            "/tmp/out.mp4",
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="cannot be empty"):
        hcnetsdk_get_file_by_name_request(
            42,
            "",
            "/tmp/out.mp4",
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="channel"):
        hcnetsdk_get_file_by_time_request(
            42,
            -1,
            start_time,
            stop_time,
            "/tmp/out.mp4",
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="file handle"):
        hcnetsdk_stop_get_file_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="file handle"):
        hcnetsdk_get_download_pos_request(-1).to_native_args_hint()


def test_sadp_lifecycle_log_and_v40_network_request_shapes() -> None:
    net_param = sadp_device_net_param(
        ipv4_address=SADP_TEST_IPV4_ADDRESS,
        ipv4_subnet_mask="255.255.255.0",
        ipv4_gateway="192.0.2.1",
        dhcp_enabled=True,
        http_port=80,
        command_port=8000,
    )
    ret_net_param = SadpDeviceRetNetParam(
        retry_modify_time=2,
        surplus_lock_time=30,
    )
    request = sadp_modify_device_net_param_v40_request(
        "00:11:22:33:44:55",
        "secret",
        net_param,
        ret_net_param=ret_net_param,
    )
    start_v30 = sadp_start_v30_request(
        install_npf=True,
        callback="cb30",
        user_data="ctx",
    )
    start_v40 = sadp_start_v40_request()
    log_request = sadp_set_log_to_file_request(
        3,
        "/tmp/sadp/",
        auto_delete=True,
    )

    assert SADP_MODIFY_DEVICE_NET_PARAM_V40 == "SADP_ModifyDeviceNetParam_V40"
    assert SADP_DEV_RET_NET_PARAM_FIELD_ORDER == (
        "byRetryModifyTime",
        "bySurplusLockTime",
        "byRes",
    )
    assert SADP_DEV_RET_NET_PARAM_BUFFER_SIZE == 128
    assert SADP_GET_VERSION == "SADP_GetSadpVersion"
    assert SADP_SET_LOG_TO_FILE == "SADP_SetLogToFile"
    assert SADP_START_V30 == "SADP_Start_V30"
    assert SADP_START_V40 == "SADP_Start_V40"
    assert SADP_STOP == "SADP_Stop"
    assert SADP_CLEARUP == "SADP_Clearup"
    assert SADP_SEND_INQUIRY == "SADP_SendInquiry"
    assert sadp_get_last_error_request() == SadpNoArgRequest(
        api=SADP_GET_LAST_ERROR
    )
    assert sadp_get_sadp_version_request().to_native_args_hint() == {
        "api": SADP_GET_VERSION,
    }
    assert sadp_stop_request().to_native_args_hint() == {"api": SADP_STOP}
    assert sadp_clearup_request().to_native_args_hint() == {"api": SADP_CLEARUP}
    assert sadp_send_inquiry_request().to_native_args_hint() == {
        "api": SADP_SEND_INQUIRY,
    }
    assert start_v30 == SadpStartRequest(
        version=30,
        install_npf=True,
        callback="cb30",
        user_data="ctx",
    )
    assert start_v30.to_native_args_hint() == {
        "api": SADP_START_V30,
        "pDeviceFindCallBack": "cb30",
        "bInstallNPF": 1,
        "pUserData": "ctx",
    }
    assert start_v40.to_native_args_hint() == {
        "api": SADP_START_V40,
        "pDeviceFindCallBack_v40": "<DeviceFindCallBack_V40>",
        "bInstallNPF": 0,
        "pUserData": "<Pointer.NULL>",
    }
    assert log_request == SadpSetLogToFileRequest(
        log_level=3,
        log_dir="/tmp/sadp/",
        auto_delete=True,
    )
    assert log_request.to_native_args_hint() == {
        "api": SADP_SET_LOG_TO_FILE,
        "nLogLevel": 3,
        "strLogDir": "/tmp/sadp/",
        "bAutoDel": 1,
    }
    assert log_request.to_native_args_hint(include_buffer=True)["strLogDir"] == (
        EXPECTED_SADP_LOG_DIR_BUFFER
    )
    assert ret_net_param.to_native_dict() == {
        "structure": "SADP_DEV_RET_NET_PARAM",
        "fieldOrder": SADP_DEV_RET_NET_PARAM_FIELD_ORDER,
        "dwSize": "sizeof(SADP_DEV_RET_NET_PARAM)",
        "byResLength": 126,
        "byRetryModifyTime": 2,
        "bySurplusLockTime": 30,
    }
    assert request == SadpModifyDeviceNetParamV40Request(
        mac="00:11:22:33:44:55",
        password="secret",
        net_param=net_param,
        ret_net_param=ret_net_param,
    )
    assert request.to_native_args_hint() == {
        "api": SADP_MODIFY_DEVICE_NET_PARAM_V40,
        "mac": "00:11:22:33:44:55",
        "password": "<password>",
        "passwordLength": 6,
        "netParam": net_param.to_native_dict(),
        "lpRetNetParam": ret_net_param.to_native_dict(),
        "dwOutBuffSize": SADP_DEV_RET_NET_PARAM_BUFFER_SIZE,
        "lastErrorApi": SADP_GET_LAST_ERROR,
    }
    assert request.to_native_args_hint(include_password=True)["password"] == "secret"

    with pytest.raises(PyEzvizError, match="30 or 40"):
        SadpStartRequest(version=31).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="log level"):
        sadp_set_log_to_file_request(-1, "/tmp/sadp/").to_native_args_hint()
    with pytest.raises(PyEzvizError, match="one byte"):
        SadpDeviceRetNetParam(retry_modify_time=300).to_native_dict()


def test_sadp_batch_results_match_rn_result_maps() -> None:
    activate = ezviz_lan_sadp_activate_batch_result(
        " CAM123456 ",
        "secret",
        code=0,
        error=0,
    )
    edit = ezviz_lan_sadp_edit_net_param_batch_result(
        "00:11:22:33:44:55",
        "secret",
        code=1,
        error=23,
    )

    assert activate == SadpBatchResult(
        identifier=" CAM123456 ",
        password="secret",
        code=0,
        error=0,
        identifier_key="serial",
    )
    assert activate.to_rn_dict() == {
        "serial": "CAM123456",
        "password": "secret",
        "code": 0,
        "error": 0,
    }
    assert activate.to_rn_dict(include_password=False)["password"] == "<password>"
    assert edit.to_rn_dict() == {
        "mac": "00:11:22:33:44:55",
        "password": "secret",
        "code": 1,
        "error": 23,
    }

    with pytest.raises(PyEzvizError, match="unsupported"):
        SadpBatchResult("CAM123456", "secret", 0, 0, "device").to_rn_dict()
    with pytest.raises(PyEzvizError, match="identifier"):
        SadpBatchResult(" ", "secret", 0, 0, "serial").to_rn_dict()
    with pytest.raises(PyEzvizError, match="password"):
        SadpBatchResult("CAM123456", "", 0, 0, "serial").to_rn_dict()


def test_sadp_network_param_rejects_invalid_fields() -> None:
    def make_net_param(
        *,
        ipv4_address: str = SADP_TEST_IPV4_ADDRESS,
        dhcp_enabled: int | bool = False,
        http_port: int = 80,
    ) -> SadpDeviceNetParam:
        return sadp_device_net_param(
            ipv4_address=ipv4_address,
            ipv4_subnet_mask="255.255.255.0",
            ipv4_gateway="192.0.2.1",
            dhcp_enabled=dhcp_enabled,
            http_port=http_port,
            command_port=8000,
        )

    with pytest.raises(PyEzvizError, match="IPv4 address"):
        make_net_param(ipv4_address="").to_native_dict()
    with pytest.raises(PyEzvizError, match="at most 16 bytes"):
        make_net_param(ipv4_address="12345678901234567").to_native_dict()
    with pytest.raises(PyEzvizError, match="between 0 and 65535"):
        make_net_param(http_port=70000).to_native_dict()
    with pytest.raises(PyEzvizError, match="one byte"):
        make_net_param(dhcp_enabled=300).to_native_dict()
    with pytest.raises(PyEzvizError, match="MAC"):
        sadp_modify_device_net_param_request(
            " ",
            "secret",
            make_net_param(),
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="password"):
        sadp_modify_device_net_param_request(
            "00:11:22:33:44:55",
            "",
            make_net_param(),
        ).to_native_args_hint()


def test_parse_ezviz_local_sdk_frame_header_from_local_trace() -> None:
    header = bytes.fromhex(
        "9e ba ac e9 01 00 00 00 00 00 00 15 00 00 00 00 "
        "00 00 31 05 ff ff ff ff 00 00 00 80 00 00 00 00"
    )

    parsed = parse_ezviz_local_sdk_frame_header(header)

    assert parsed.magic == bytes.fromhex("9e ba ac e9")
    assert parsed.version == 0x01000000
    assert parsed.sequence == 0x15
    assert parsed.marker == 0
    assert parsed.command == 0x3105
    assert parsed.status == 0xFFFFFFFF
    assert parsed.body_length == 0x80
    assert parsed.reserved == 0


def test_build_ezviz_local_sdk_frame_header_matches_local_shape() -> None:
    header = build_ezviz_local_sdk_frame_header(
        command=0x3105,
        body_length=0x80,
        sequence=0x15,
    )

    assert header == bytes.fromhex(
        "9e ba ac e9 01 00 00 00 00 00 00 15 00 00 00 00 "
        "00 00 31 05 ff ff ff ff 00 00 00 80 00 00 00 00"
    )


def test_build_and_parse_ezviz_local_sdk_frame_round_trips_body() -> None:
    body = b"<Request><Channel>1</Channel></Request>"

    frame = build_ezviz_local_sdk_frame(
        command=0x2011,
        body=body,
        sequence=7,
    )

    parsed = parse_ezviz_local_sdk_frame(frame)

    assert parsed.header.command == 0x2011
    assert parsed.header.sequence == 7
    assert parsed.header.body_length == len(parsed.body)
    assert parsed.body == body


def test_encrypt_ezviz_local_sdk_body_aes_cbc_round_trips() -> None:
    key = b"0123456789abcdef"
    iv = b"abcdef0123456789"
    body = b"<Request><Session>7</Session></Request>"

    encrypted = encrypt_ezviz_local_sdk_body_aes_cbc(body, key=key, iv=iv)

    assert len(encrypted) % 16 == 0
    assert encrypted != body
    assert decrypt_ezviz_local_sdk_body_aes_cbc(encrypted, key=key, iv=iv) == body


def test_build_encrypted_ezviz_local_sdk_frame_wraps_encrypted_body() -> None:
    body = b"<Request/>"
    frame = build_encrypted_ezviz_local_sdk_frame(
        command=0x3105,
        body=body,
        key="0123456789abcdef",
        iv="abcdef0123456789",
        sequence=19,
    )

    parsed = parse_ezviz_local_sdk_frame(frame)

    assert parsed.header.command == 0x3105
    assert parsed.header.sequence == 19
    assert parsed.header.body_length == 16
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        parsed.body,
        key="0123456789abcdef",
        iv="abcdef0123456789",
    ) == body


def test_build_ezviz_local_sdk_ssl_frame_appends_ciphertext_md5_trailer() -> None:
    body = b"<Request/>"
    frame = build_ezviz_local_sdk_ssl_frame(
        command=0x2011,
        body=body,
        key=LOCAL_SDK_TEST_KEY,
        iv=LOCAL_SDK_SSL_IV,
        sequence=16,
    )

    parsed = parse_ezviz_local_sdk_frame(frame)

    assert parsed.header.command == 0x2011
    assert parsed.header.sequence == 16
    assert parsed.header.body_length == 16
    assert parsed.trailer == hashlib.md5(
        parsed.body, usedforsecurity=False
    ).hexdigest().encode("ascii")
    assert len(frame) == 32 + parsed.header.body_length + 32
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        parsed.body,
        key=LOCAL_SDK_TEST_KEY,
        iv=LOCAL_SDK_SSL_IV,
    ) == body


def test_ezviz_cas_device_info_derives_local_sdk_iv() -> None:
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
        encrypt_type=2,
    )

    assert device_info.key_bytes == LOCAL_SDK_TEST_KEY
    assert device_info.iv_bytes == LOCAL_SDK_TEST_IV
    assert ezviz_local_sdk_iv("CAM123456", "0123456") == LOCAL_SDK_TEST_IV


def test_ezviz_cas_device_info_accepts_base64_local_sdk_key() -> None:
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="MTIzNDU2Nzg5MGFiY2RlZg==",
        encrypt_type=2,
    )

    assert device_info.key_bytes == LOCAL_SDK_TEST_KEY


def test_ezviz_local_sdk_ssl_iv_uses_app_prefix_and_zero_tail() -> None:
    iv = ezviz_local_sdk_ssl_iv()

    assert iv == b"01234567" + bytes(8)


def test_build_ezviz_cas_encrypted_local_sdk_frame_uses_device_info() -> None:
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )
    body = "<Request><Session>1</Session></Request>"

    frame = build_ezviz_cas_encrypted_local_sdk_frame(
        command=EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND,
        body=body,
        device_info=device_info,
        sequence=21,
    )
    parsed = parse_ezviz_local_sdk_frame(frame)

    assert parsed.header.command == EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND
    assert parsed.header.sequence == 21
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        parsed.body,
        key=device_info.key_bytes,
        iv=device_info.iv_bytes,
    ) == body.encode()


def test_build_ezviz_cas_ssl_local_sdk_frame_uses_cas_key_and_md5_trailer() -> None:
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )
    body = "<Request><Session>1</Session></Request>"

    frame = build_ezviz_cas_ssl_local_sdk_frame(
        command=EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND,
        body=body,
        device_info=device_info,
        iv=LOCAL_SDK_SSL_IV,
        sequence=17,
    )
    parsed = parse_ezviz_local_sdk_frame(frame)

    assert parsed.header.command == EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND
    assert parsed.header.sequence == 17
    assert parsed.trailer == hashlib.md5(
        parsed.body, usedforsecurity=False
    ).hexdigest().encode("ascii")
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        parsed.body,
        key=device_info.key_bytes,
        iv=LOCAL_SDK_SSL_IV,
    ) == body.encode()


def test_build_ezviz_local_preview_request_body_uses_observed_tag_order() -> None:
    body = build_ezviz_local_preview_request_body(
        operation_code="op&code",
        channel=1,
        receiver_info="receiver<info>",
        receiver_info_ex="receiver-ex",
        authentication="auth",
        uuid="uuid",
        timestamp=123456,
    )

    assert body == EXPECTED_PREVIEW_XML
    assert classify_ezviz_local_sdk_body(body).xml_tags == (
        "Request",
        "OperationCode",
        "Channel",
        "ReceiverInfo",
        "IsEncrypt",
        "ReceiverInfoEx",
        "Authentication",
        "Uuid",
        "Timestamp",
    )


def test_build_ezviz_local_preview_request_body_supports_public_key() -> None:
    body = build_ezviz_local_preview_request_body(
        operation_code="op",
        channel=1,
        receiver_info="receiver",
        receiver_info_ex="receiver-ex",
        uuid="uuid",
        timestamp=123456,
        public_key="MFkwEwYH<key>",
    )

    assert body == EXPECTED_PREVIEW_PUBLIC_KEY_XML
    assert classify_ezviz_local_sdk_body(body).xml_tags == (
        "Request",
        "OperationCode",
        "Channel",
        "ReceiverInfo",
        "IsEncrypt",
        "ReceiverInfoEx",
        "Uuid",
        "Timestamp",
        "PublicKey",
    )


def test_build_ezviz_local_preview_request_body_supports_structured_receiver_info() -> None:
    body = build_ezviz_local_preview_request_body(
        operation_code="op",
        channel=1,
        identifier="ident",
        receiver_info=EzvizLocalReceiverInfo(
            nat_address="192.0.2.10",
            nat_port=9010,
            upnp_address="",
            upnp_port=0,
            inner_address="192.0.2.20",
            inner_port=9020,
            stream_type="MAIN",
        ),
        receiver_info_ex="receiver-ex",
        udt=1,
        nat=2,
        port_guess_type=5,
        timeout=30,
        heartbeat_interval=10,
    )

    assert body == EXPECTED_STRUCTURED_PREVIEW_XML
    assert classify_ezviz_local_sdk_body(body).xml_tags == (
        "Request",
        "OperationCode",
        "Channel",
        "Identifier",
        "ReceiverInfo",
        "NatAddress",
        "NatPort",
        "UPnPAddress",
        "UPnPPort",
        "InnerAddress",
        "InnerPort",
        "StreamType",
        "IsEncrypt",
        "Udt",
        "Nat",
        "PortGuessType",
        "Timeout",
        "HeartbeatInterval",
        "ReceiverInfoEx",
    )


def test_ezviz_local_receiver_info_rejects_negative_ports() -> None:
    request = EzvizLocalPreviewRequest(
        operation_code="op",
        channel=1,
        receiver_info=EzvizLocalReceiverInfo(nat_port=-1),
        receiver_info_ex="receiver-ex",
    )

    with pytest.raises(PyEzvizError, match="nat_port"):
        request.to_xml()


def test_build_ezviz_local_preview_request_body_supports_structured_receiver_info_ex() -> None:
    body = build_ezviz_local_preview_request_body(
        operation_code="op",
        channel=1,
        receiver_info="receiver",
        receiver_info_ex=EzvizLocalReceiverInfoEx(uuid="uuid", timestamp=123456),
    )

    assert body == EXPECTED_STRUCTURED_PREVIEW_EX_XML
    assert classify_ezviz_local_sdk_body(body).xml_tags == (
        "Request",
        "OperationCode",
        "Channel",
        "ReceiverInfo",
        "IsEncrypt",
        "ReceiverInfoEx",
        "Authentication",
        "Uuid",
        "Timestamp",
    )


def test_ezviz_local_preview_request_to_xml_matches_builder() -> None:
    request = EzvizLocalPreviewRequest(
        operation_code="op",
        channel=2,
        receiver_info="receiver",
        receiver_info_ex="receiver-ex",
    )

    assert request.to_xml() == build_ezviz_local_preview_request_body(
        operation_code="op",
        channel=2,
        receiver_info="receiver",
        receiver_info_ex="receiver-ex",
    )


def test_build_ezviz_local_stream_setup_request_body_uses_observed_shape() -> None:
    body = build_ezviz_local_stream_setup_request_body(session="1", rate=0, mode=1)

    assert body == EXPECTED_STREAM_SETUP_XML
    assert classify_ezviz_local_sdk_body(body).xml_tags == (
        "Request",
        "Session",
        "Rate",
        "Mode",
    )


def test_parse_ezviz_local_sdk_xml_fields_extracts_response_values() -> None:
    frame = build_ezviz_local_sdk_frame(
        command=0x2012,
        body=(
            "<Response><Result>0</Result><Session>765</Session>"
            "<StreamHeader>header</StreamHeader></Response>"
        ),
    )

    fields = parse_ezviz_local_sdk_xml_fields(parse_ezviz_local_sdk_frame(frame))

    assert fields == {
        "Result": "0",
        "Session": "765",
        "StreamHeader": "header",
    }


def test_encrypt_ezviz_local_sdk_body_aes_cbc_rejects_bad_key_length() -> None:
    with pytest.raises(PyEzvizError, match="key"):
        encrypt_ezviz_local_sdk_body_aes_cbc(b"body", key=b"short", iv=b"0" * 16)


def test_ezviz_local_sdk_iv_rejects_bad_length() -> None:
    with pytest.raises(PyEzvizError, match="16 bytes"):
        ezviz_local_sdk_iv("CAM123", "short")


def test_read_ezviz_local_sdk_frame_handles_fragmented_socket_reads() -> None:
    body = b"<Response/>"
    frame = build_ezviz_local_sdk_frame(command=0x2012, body=body)
    sock = _FragmentedSocket([frame[:5], frame[5:33], frame[33:]])

    parsed = read_ezviz_local_sdk_frame(sock)

    assert parsed.header.command == 0x2012
    assert parsed.body == body


def test_classify_ezviz_local_sdk_body_detects_xml_tags_only() -> None:
    shape = classify_ezviz_local_sdk_body(
        b'<?xml version="1.0"?><Response><Result>0</Result></Response>'
    )

    assert shape.kind == "xml"
    assert shape.length > 0
    assert shape.xml_offset == 0
    assert shape.xml_tags == ("Response", "Result")
    assert shape.printable_ratio == 1.0


def test_classify_ezviz_local_sdk_body_detects_prefixed_xml() -> None:
    shape = classify_ezviz_local_sdk_body(
        b"\x01\x02\x00\x00<?xml version=\"1.0\"?><Response/>"
    )

    assert shape.kind == "prefixed_xml"
    assert shape.xml_offset == 4
    assert shape.xml_tags == ("Response",)


def test_classify_ezviz_local_sdk_body_detects_opaque_binary() -> None:
    shape = classify_ezviz_local_sdk_body(bytes(range(128, 256)))

    assert shape.kind == "opaque_binary"
    assert shape.xml_offset is None
    assert shape.xml_tags == ()
    assert shape.high_bit_ratio == 1.0


def test_classify_ezviz_local_sdk_body_detects_empty_body() -> None:
    shape = classify_ezviz_local_sdk_body(b"")

    assert shape.kind == "empty"
    assert shape.length == 0
    assert shape.entropy_bits_per_byte == 0.0


def test_classify_hcnetsdk_tcp_payload_detects_tls_records() -> None:
    shape = classify_hcnetsdk_tcp_payload(bytes.fromhex("16 03 01 00 04 01 02 03 04"))

    assert shape.kind == "tls_record"
    assert shape.length == 9
    assert shape.u16be_0 == 0x1603
    assert shape.u32be_0 == 0x16030100


def test_classify_hcnetsdk_tcp_payload_detects_length_prefixed_binary() -> None:
    payload = len(b"\x00\x00\x00\x0cabcdefgh").to_bytes(4, "big") + b"abcdefgh"

    shape = classify_hcnetsdk_tcp_payload(payload)

    assert shape.kind == "length_prefixed_binary"
    assert shape.declared_length_offset == 0
    assert shape.declared_length == len(payload)
    assert shape.u32be_0 == len(payload)
    assert shape.u32be_4 == int.from_bytes(b"abcd", "big")
    assert shape.u32le_4 == int.from_bytes(b"abcd", "little")
    assert shape.printable_ratio > HCNETSDK_TCP_MIN_PRINTABLE_RATIO


def test_classify_hcnetsdk_tcp_payload_detects_local_sdk_frame() -> None:
    frame = build_ezviz_local_sdk_frame(command=EZVIZ_LOCAL_SDK_PREVIEW_COMMAND)

    shape = classify_hcnetsdk_tcp_payload(frame)

    assert shape.kind == "ezviz_local_sdk_frame"
    assert shape.u32be_0 == 0x9EBAACE9


def test_parse_hcnetsdk_tcp_shape_log_line_from_narrow_hook() -> None:
    line = (
        "[hcnetsdk-send] fd=42 192.0.2.10:8000 "
        "tcpKind=opaque_binary tcpLen=84 captured=84 fp128=84:0123abcd "
        f"printable={HCNETSDK_TCP_LOG_PRINTABLE_RATIO} "
        f"nulls={HCNETSDK_TCP_LOG_NULL_RATIO} "
        f"high={HCNETSDK_TCP_LOG_HIGH_BIT_RATIO} "
        "u16be0=0x1234 u16le0=0x3412 u32be0=0x12345678 u32le0=0x78563412 "
        "u32be4=0x00000054 u32le4=0x54000000 "
        "u32be8=0x00000001 u32le8=0x01000000 "
        "u32be12=0x00000100 u32le12=0x00010000 "
        "lengthCandidates=u32be@4=84,u16le@12=80"
    )

    record = parse_hcnetsdk_tcp_shape_log_line(line)

    assert record is not None
    assert record.direction == "send"
    assert record.fd == 42
    assert record.host == "192.0.2.10"
    assert record.port == 8000
    assert record.shape.kind == "opaque_binary"
    assert record.shape.length == 84
    assert record.shape.printable_ratio == HCNETSDK_TCP_LOG_PRINTABLE_RATIO
    assert record.shape.null_ratio == HCNETSDK_TCP_LOG_NULL_RATIO
    assert record.shape.high_bit_ratio == HCNETSDK_TCP_LOG_HIGH_BIT_RATIO
    assert record.shape.u16be_0 == 0x1234
    assert record.shape.u16le_0 == 0x3412
    assert record.shape.u32be_0 == 0x12345678
    assert record.shape.u32le_0 == 0x78563412
    assert record.shape.u32be_4 == 84
    assert record.shape.u32le_4 == 0x54000000
    assert record.shape.u32be_8 == 1
    assert record.shape.u32le_8 == 0x01000000
    assert record.shape.u32be_12 == 256
    assert record.shape.u32le_12 == 0x00010000
    assert record.shape.declared_length_offset == 4
    assert record.shape.declared_length == 84
    assert record.captured_length == 84
    assert record.fingerprint == "84:0123abcd"
    assert record.length_candidates == {"u32be@4": 84, "u16le@12": 80}


def test_parse_hcnetsdk_tcp_shape_log_line_ignores_other_lines() -> None:
    assert parse_hcnetsdk_tcp_shape_log_line("[hcnetsdk-connect] fd=1 ret=0") is None


def test_parse_hcnetsdk_semantic_log_line_from_login_event() -> None:
    event = parse_hcnetsdk_semantic_log_line(
        "[hcnetsdk-semantic] HCNETUtil.s enter "
        "ip=192.0.2.10 port=8000 user=admin pwdLen=6"
    )

    assert event is not None
    assert event.name == "HCNETUtil.s"
    assert event.phase == "enter"
    assert event.fields == {
        "ip": "192.0.2.10",
        "port": "8000",
        "user": "admin",
        "pwdLen": "6",
    }


def test_parse_hcnetsdk_semantic_log_line_from_keyframe_event() -> None:
    event = parse_hcnetsdk_semantic_log_line(
        "[hcnetsdk-semantic] Java HCNetSDK.NET_DVR_MakeKeyFrame leave ret=true"
    )

    assert event is not None
    assert event.name == "Java HCNetSDK.NET_DVR_MakeKeyFrame"
    assert event.phase == "leave"
    assert event.fields == {"ret": "true"}


def test_parse_hcnetsdk_semantic_log_line_ignores_other_lines() -> None:
    assert parse_hcnetsdk_semantic_log_line("[hcnetsdk-send] fd=1") is None
    assert (
        parse_hcnetsdk_semantic_log_line(
            "[hcnetsdk-semantic] waiting for Core_SimpleCommandToDvr "
            "symbol=Core_SimpleCommandToDvr"
        )
        is None
    )
    assert (
        parse_hcnetsdk_semantic_log_line(
            "[hcnetsdk-semantic] Java HCNetSDK login hooks unavailable "
            "TypeError: cannot read property 'overloads' of undefined"
        )
        is None
    )


def test_summarize_hcnetsdk_command_trace_correlates_semantic_boundaries() -> None:
    summary = summarize_hcnetsdk_command_trace(
        [
            (
                "[hcnetsdk-semantic] HCNETUtil.s enter "
                "ip=192.0.2.10 port=8000 user=admin pwdLen=6"
            ),
            (
                "[hcnetsdk-send] fd=296 192.0.2.10:8000 "
                "tcpKind=opaque_binary tcpLen=224 captured=224 fp128=128:93276c8d "
                "printable=0.28 nulls=0.30 high=0.30 "
                "u32be0=0xe0 u32le0=0xe0000000 "
                "u32be4=0x5a000000 u32le4=0x5a "
                "lengthCandidates=u32be@0=224,u32le@4=90"
            ),
            (
                "[hcnetsdk-send] fd=296 192.0.2.10:8000 "
                "tcpKind=binary tcpLen=84 captured=84 fp128=84:b0b0718e "
                "printable=0.24 nulls=0.46 high=0.19 "
                "u32be0=0x54 u32le0=0x54000000 "
                "u32be4=0x5a000000 u32le4=0x5a "
                "lengthCandidates=u32be@0=84,u32le@4=90"
            ),
            "[hcnetsdk-semantic] HCNETUtil.s leave ret=0",
            (
                "[hcnetsdk-send] fd=231 192.0.2.10:8000 "
                "tcpKind=binary tcpLen=36 captured=36 fp128=36:11b54ed7 "
                "printable=0.11 nulls=0.53 high=0.14 "
                "u32be0=0x24 u32le0=0x24000000 "
                "u32be4=0x63000000 u32le4=0x63 "
                "lengthCandidates=u32be@0=36,u32le@4=99"
            ),
            (
                "[hcnetsdk-recv] fd=240 192.0.2.10:8000 "
                "tcpKind=interleaved_media tcpLen=1448 captured=512 "
                "fp128=128:abc printable=0.20 nulls=0.10 high=0.50 "
                "u32be0=0x24000000 u32le0=0x24"
            ),
            "[hcnetsdk-semantic] DeviceInfoEx.loginPlayDevice leave ret=0",
            "[hcnetsdk-semantic] Java HCNetSDK.NET_DVR_MakeKeyFrame leave ret=true",
        ]
    )

    assert summary.settings_login_commands == (90, 90)
    assert summary.followup_commands == (99,)
    assert summary.settings_login_success is True
    assert summary.play_device_login_success is True
    assert summary.keyframe_requested is True
    assert summary.media_on_command_socket is True


def test_iter_hcnetsdk_tcp_frame_shapes_pairs_split_response() -> None:
    lines = [
        (
            "[hcnetsdk-recv] fd=250 192.0.2.10:8000 "
            "tcpKind=binary tcpLen=16 captured=16 fp128=16:ae3f80bf "
            "printable=0.25 nulls=0.56 high=0.06 "
            "u32be0=0xd0 u32le0=0xd0000000 "
            "u32be4=0x00000001 u32le4=0x01000000 "
            "u32be8=0x00000001 u32le8=0x01000000 "
            "u32be12=0x00000000 u32le12=0x00000000 "
            "lengthCandidates=u32be@0=208"
        ),
        (
            "[hcnetsdk-recv] fd=250 192.0.2.10:8000 "
            "tcpKind=opaque_binary tcpLen=192 captured=192 fp128=128:60a94981 "
            "printable=0.59 nulls=0.01 high=0.33 "
            "u32be0=0x2cf7bfa5 u32le0=0xa5bff72c"
        ),
    ]
    records = [parse_hcnetsdk_tcp_shape_log_line(line) for line in lines]

    frames = list(iter_hcnetsdk_tcp_frame_shapes(record for record in records if record))

    assert len(frames) == 1
    assert frames[0].direction == "recv"
    assert frames[0].fd == 250
    assert frames[0].total_length == 208
    assert frames[0].body_length == 192
    assert frames[0].header_shape.u32be_4 == 1
    assert frames[0].header_shape.u32be_8 == 1
    assert frames[0].body_shape is not None
    assert frames[0].body_shape.kind == "opaque_binary"
    assert frames[0].body_shape.length == 192


def test_iter_hcnetsdk_tcp_frame_shapes_yields_whole_write_shape() -> None:
    record = parse_hcnetsdk_tcp_shape_log_line(
        "[hcnetsdk-send] fd=250 192.0.2.10:8000 "
        "tcpKind=opaque_binary tcpLen=224 captured=224 fp128=128:93276c8d "
        "printable=0.28 nulls=0.30 high=0.30 "
        "u32be0=0xe0 u32le0=0xe0000000 "
        "u32be4=0x5a000000 u32le4=0x0000005a "
        "u32be8=0x00000000 u32le8=0x00000000 "
        "u32be12=0x00000100 u32le12=0x00010000 "
        "lengthCandidates=u32be@0=224,u32le@4=90,u32le@12=256"
    )

    frames = list(iter_hcnetsdk_tcp_frame_shapes([record] if record else []))

    assert len(frames) == 1
    assert frames[0].direction == "send"
    assert frames[0].total_length == 224
    assert frames[0].body_length == 208
    assert frames[0].header_shape.u32le_4 == 90
    assert frames[0].write_command_candidate == 90
    assert frames[0].header_shape.u32be_12 == 256
    assert frames[0].body_shape is None
    assert frames[0].write_command_role == "settings_login"


def test_hcnetsdk_command_candidate_role_labels_observed_values() -> None:
    assert (
        hcnetsdk_command_candidate_role(HCNETSDK_COMMAND_CANDIDATE_SETTINGS_LOGIN)
        == "settings_login"
    )
    assert hcnetsdk_command_candidate_role(HCNETSDK_COMMAND_CANDIDATE_CONTROL) == "control"
    assert hcnetsdk_command_candidate_role(None) is None
    assert hcnetsdk_command_candidate_role(12345) is None


def test_iter_hcnetsdk_tcp_frame_shapes_uses_header_word_when_candidate_missing() -> None:
    records = [
        parse_hcnetsdk_tcp_shape_log_line(
            "[hcnetsdk-recv] fd=266 192.0.2.10:8000 "
            "tcpKind=binary tcpLen=16 captured=16 fp128=16:fa807bfd "
            "printable=0.00 nulls=0.75 high=0.13 "
            "u32be0=0x12a8 u32le0=0xa8120000 "
            "u32be4=0x000000ab u32le4=0xab000000 "
            "u32be8=0x00000001 u32le8=0x01000000 "
            "u32be12=0x00000000 u32le12=0x00000000 "
            "lengthCandidates=u32be@4=171,u32be@8=1"
        ),
        parse_hcnetsdk_tcp_shape_log_line(
            "[hcnetsdk-recv] fd=266 192.0.2.10:8000 "
            "tcpKind=binary tcpLen=4760 captured=512 fp128=128:c849f99f "
            "printable=0.00 nulls=1.00 high=0.00 "
            "u32be0=0x1298 u32le0=0x98120000 "
            "lengthCandidates=u32be@0=4760"
        ),
    ]

    frames = list(iter_hcnetsdk_tcp_frame_shapes(record for record in records if record))

    assert len(frames) == 1
    assert frames[0].total_length == 4776
    assert frames[0].body_length == 4760
    assert frames[0].header_shape.u32be_4 == 171
    assert frames[0].write_command_candidate is None
    assert frames[0].body_shape is not None
    assert frames[0].body_shape.length == 4760


def test_iter_hcnetsdk_tcp_frame_shapes_skips_body_like_recv_record() -> None:
    record = parse_hcnetsdk_tcp_shape_log_line(
        "[hcnetsdk-recv] fd=266 192.0.2.10:8000 "
        "tcpKind=binary tcpLen=4760 captured=512 fp128=128:c849f99f "
        "printable=0.00 nulls=1.00 high=0.00 "
        "u32be0=0x1298 u32le0=0x98120000 "
        "lengthCandidates=u32be@0=4760"
    )

    frames = list(iter_hcnetsdk_tcp_frame_shapes([record] if record else []))

    assert frames == []


def test_parse_hcnetsdk_tcp_frame_header_matches_split_response() -> None:
    header = parse_hcnetsdk_tcp_frame_header(
        bytes.fromhex("00 00 00 d0 00 00 00 01 00 00 00 01 00 00 00 00")
    )

    assert HCNETSDK_TCP_HEADER_LENGTH == 16
    assert header.total_length == 208
    assert header.body_length == 192
    assert header.field_4 == 1
    assert header.field_8 == 1
    assert header.field_12 == 0


def test_parse_hcnetsdk_tcp_frame_round_trips_generic_wrapper() -> None:
    frame_bytes = build_hcnetsdk_tcp_frame(
        HCNETSDK_TCP_TEST_BODY, field_4=99, field_8=1
    )

    frame = parse_hcnetsdk_tcp_frame(frame_bytes)

    assert frame.header.total_length == HCNETSDK_TCP_HEADER_LENGTH + len(
        HCNETSDK_TCP_TEST_BODY
    )
    assert frame.header.field_4 == 99
    assert frame.header.field_8 == 1
    assert frame.header.field_12 == 0
    assert frame.body == HCNETSDK_TCP_TEST_BODY
    assert frame.to_bytes() == frame_bytes


def test_read_hcnetsdk_tcp_frame_tolerates_native_short_ack() -> None:
    sock = _FakeSocket([bytes.fromhex("0000000800000019000000080000001a")])

    frame = read_hcnetsdk_tcp_frame(sock)

    assert frame.header.total_length == HCNETSDK_TCP_HEADER_LENGTH
    assert frame.header.field_4 == 25
    assert frame.header.field_8 == 8
    assert frame.header.field_12 == 26
    assert not frame.body


def test_parse_hcnetsdk_tcp_frame_rejects_truncated_body() -> None:
    with pytest.raises(PyEzvizError, match="truncated"):
        parse_hcnetsdk_tcp_frame(bytes.fromhex("00 00 00 20") + (b"\x00" * 12))


def test_classify_hcnetsdk_tcp_payload_detects_interleaved_media() -> None:
    shape = classify_hcnetsdk_tcp_payload(bytes.fromhex("24 00 00 01 80"))

    assert shape.kind == "interleaved_media"
    assert shape.u16be_0 == 0x2400


def test_parse_hcnetsdk_tcp_shape_log_line_from_media_trace() -> None:
    line = (
        "[hcnetsdk-recv] fd=240 192.0.2.10:8000 "
        "tcpKind=interleaved_media tcpLen=7988 captured=512 fp128=128:1aeb56e5 "
        "printable=0.37 nulls=0.02 high=0.46 "
        "u16be0=0x2400 u16le0=0x24 u32be0=0x24000001 u32le0=0x1000024"
    )

    record = parse_hcnetsdk_tcp_shape_log_line(line)

    assert record is not None
    assert record.direction == "recv"
    assert record.fd == 240
    assert record.shape.kind == "interleaved_media"
    assert record.shape.length == 7988
    assert record.captured_length == 512
    assert record.fingerprint == "128:1aeb56e5"
    assert record.shape.u16be_0 == 0x2400


def test_parse_ezviz_local_sdk_frame_header_rejects_bad_magic() -> None:
    with pytest.raises(PyEzvizError, match="magic"):
        parse_ezviz_local_sdk_frame_header(b"bad" + (b"x" * 29))


def test_parse_ezviz_interleaved_rtp_frame_header_from_local_trace() -> None:
    parsed = parse_ezviz_interleaved_rtp_frame_header(bytes.fromhex("24 00 05 86"))

    assert parsed.channel == 0
    assert parsed.payload_length == 1414


def test_build_ezviz_interleaved_rtp_frame_header_round_trips() -> None:
    header = build_ezviz_interleaved_rtp_frame_header(
        channel=2,
        payload_length=188,
    )

    parsed = parse_ezviz_interleaved_rtp_frame_header(header)

    assert header == bytes.fromhex("24 02 00 bc")
    assert parsed.channel == 2
    assert parsed.payload_length == 188


def test_read_ezviz_interleaved_rtp_frame_handles_fragmented_socket_reads() -> None:
    payload = b"rtp!"
    sock = _FragmentedSocket(
        [
            bytes.fromhex("24"),
            bytes.fromhex("00 00"),
            bytes.fromhex("04"),
            payload[:2],
            payload[2:],
        ]
    )

    frame = read_ezviz_interleaved_rtp_frame(sock)

    assert frame.header.channel == 0
    assert frame.header.payload_length == 4
    assert frame.payload == payload


def test_read_ezviz_interleaved_rtp_frame_timeout_raises_device_exception() -> None:
    class TimeoutSocket:
        def recv(self, length: int) -> bytes:
            raise TimeoutError

    with pytest.raises(DeviceException, match="offline or unreachable"):
        read_ezviz_interleaved_rtp_frame(TimeoutSocket())


def test_read_ezviz_interleaved_rtp_frame_after_prefix_keeps_local_preface() -> None:
    prefix = bytes.fromhex(
        "01 00 01 01 00 28 00 00 00 00 27 29 45 38 37 32"
    )
    payload = b"rtp-payload"
    sock = _FragmentedSocket(
        [
            prefix[:3],
            prefix[3:],
            bytes.fromhex("24 00"),
            len(payload).to_bytes(2, "big"),
            payload,
        ]
    )

    read = read_ezviz_interleaved_rtp_frame_after_prefix(sock)

    assert read.prefix == prefix
    assert read.frame.header.channel == 0
    assert read.frame.header.payload_length == len(payload)
    assert read.frame.payload == payload


def test_read_ezviz_interleaved_rtp_frame_after_prefix_rejects_long_preface() -> None:
    sock = _FragmentedSocket([b"abcdef"])

    with pytest.raises(PyEzvizError, match="prefix exceeded"):
        read_ezviz_interleaved_rtp_frame_after_prefix(sock, max_prefix_bytes=3)


def test_read_hcnetsdk_command_port_interleaved_frame_uses_total_length() -> None:
    prefix = b"preface"
    payload = b"a" * 1460
    next_payload = b"next"
    sock = _FragmentedSocket(
        [
            prefix,
            bytes.fromhex("24 00 b8 05"),
            payload,
            bytes.fromhex("24 00 08 00"),
            next_payload,
        ]
    )

    first = read_hcnetsdk_command_port_interleaved_frame_after_prefix(sock)
    second = read_hcnetsdk_command_port_interleaved_frame_after_prefix(sock)

    assert first.prefix == prefix
    assert first.frame.header.channel == 0
    assert first.frame.header.payload_length == len(payload)
    assert first.frame.payload == payload
    assert not second.prefix
    assert second.frame.header.payload_length == len(next_payload)
    assert second.frame.payload == next_payload


def test_read_hcnetsdk_command_port_interleaved_frame_rejects_short_length() -> None:
    sock = _FragmentedSocket([bytes.fromhex("24 00 03 00")])

    with pytest.raises(PyEzvizError, match="length is invalid"):
        read_hcnetsdk_command_port_interleaved_frame_after_prefix(sock)


def test_hcnetsdk_command_port_login_request_matches_native_trace() -> None:
    public_der = bytes.fromhex(
        "30818902818100d2e10c644ddf15515e457d2f76992d96c23c964f1175bffcb8ae7"
        "e3a73f59b05a49e7fe2d8d32362a7804dac6e1f4312805be654faed038f93570"
        "ecdedfe530f75ce05821d529f4cbc41b458f5bb507c074f140ca0515d29b2bf"
        "75d686d9e056ca6a877277bf4d5b02a71f90b6947b5bee494ca921aed4fc20"
        "eba27b55a26db70203010001"
    )

    frame = hcnetsdk_command_port_login_request_frame(
        public_der,
        username="admin",
        local_ip="192.0.2.56",
    )

    assert frame == bytes.fromhex(
        "000000e05a000000000000000001000005013d4b00000001380200c00000000000006f0061"
        "646d696e000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000030818902818100d2e10c644ddf15515e457d2f76992d96c23c964f"
        "1175bffcb8ae7e3a73f59b05a49e7fe2d8d32362a7804dac6e1f4312805be654faed038f93"
        "570ecdedfe530f75ce05821d529f4cbc41b458f5bb507c074f140ca0515d29b2bf75d686d9"
        "e056ca6a877277bf4d5b02a71f90b6947b5bee494ca921aed4fc20eba27b55a26db7020301"
        "0001"
    )


def test_hcnetsdk_command_port_login_proof_uses_native_digest_branches() -> None:
    seed = b"s" * 64
    challenge = b"0123456789abcdef0123456789abcdef"

    digest = hcnetsdk_command_port_password_digest("admin", b"123456", seed)
    primary, secondary = hcnetsdk_command_port_login_proof(
        "admin",
        b"123456",
        challenge,
        seed,
    )

    # These expected values mirror the device's native command-port handshake.
    assert digest == hashlib.sha256(  # codeql[py/weak-sensitive-data-hashing]
        b"admin" + seed + b"123456"
    ).hexdigest().encode()
    assert primary == hmac.new(  # codeql[py/weak-sensitive-data-hashing,py/weak-cryptographic-algorithm]
        challenge,
        b"admin",
        hashlib.md5,
    ).digest()
    assert secondary == hmac.new(  # codeql[py/weak-sensitive-data-hashing,py/weak-cryptographic-algorithm]
        challenge,
        digest,
        hashlib.md5,
    ).digest()


def test_hcnetsdk_command_port_login_proof_frame_shape() -> None:
    seed = b"s" * 64
    challenge = b"0123456789abcdef0123456789abcdef"

    frame = hcnetsdk_command_port_login_proof_frame(
        username="admin",
        password=b"123456",
        challenge=challenge,
        password_seed=seed,
        local_ip="192.0.2.56",
    )
    parsed = parse_hcnetsdk_tcp_frame(frame)
    primary, secondary = hcnetsdk_command_port_login_proof(
        "admin",
        b"123456",
        challenge,
        seed,
    )

    assert parsed.header.total_length == 84
    assert parsed.header.field_4 == 0x5A000000
    assert parsed.header.field_12 == 0x00010000
    assert parsed.body[:20] == bytes.fromhex("05013d4b00000001380200c00000000000006f00")
    assert parsed.body[20:36] == primary
    assert parsed.body[36:52] == b"\x00" * 16
    assert parsed.body[52:68] == secondary


def test_hcnetsdk_command_port_auth_word_matches_native_trace_vectors() -> None:
    session_id = bytes.fromhex("71f872b7")
    auth_seed = 0x143D7840
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )

    assert (
        hcnetsdk_command_port_auth_word(
            session_id=session_id,
            auth_seed=auth_seed,
            command_id=0x11000,
            key=key,
        )
        == 0x8AA5DD6C
    )
    assert (
        hcnetsdk_command_port_auth_word(
            session_id=session_id,
            auth_seed=auth_seed,
            command_id=0x111050,
            key=key,
            addend=0x71F872B9,
        )
        == 0xBBD883CC
    )
    assert (
        hcnetsdk_command_port_auth_word(
            session_id=session_id,
            auth_seed=auth_seed,
            command_id=0x30000,
            key=key,
            addend=0x71F872BC,
        )
        == 0x6207A7FB
    )


def test_hcnetsdk_command_port_auth_word_includes_native_mask_seed() -> None:
    session_id = bytes.fromhex("71f872b7")
    auth_seed = 0x143D7840
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )

    assert (
        hcnetsdk_command_port_auth_word(
            session_id=session_id,
            auth_seed=auth_seed,
            command_id=0x11000,
            key=key,
            mask_seed=b"\x01\x02\x03\x04\x05\x06",
        )
        != 0x8AA5DD6C
    )


def test_hcnetsdk_command_port_control_frame_builds_native_post_login_header() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )

    frame = hcnetsdk_command_port_control_frame(
        session_id=bytes.fromhex("71f872b7"),
        auth_seed=0x143D7840,
        command_id=0x111050,
        key=key,
        local_ip="172.18.0.3",
        addend=0x71F872B9,
    )

    assert frame == bytes.fromhex(
        "0000002063000000bbd883cc00111050030012ac71f872b70000000000000000"
    )


def test_hcnetsdk_command_port_control_frame_appends_command_tail() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )

    frame = hcnetsdk_command_port_control_frame(
        session_id=HCNETSDK_COMMAND_PORT_TEST_SESSION_ID,
        auth_seed=0x143D7840,
        command_id=0x11000,
        key=key,
        local_ip="192.0.2.56",
        body_tail=HCNETSDK_COMMAND_PORT_TEST_BODY_TAIL,
    )
    parsed = parse_hcnetsdk_tcp_frame(frame)

    assert parsed.header.field_4 == 0x63000000
    assert parsed.header.field_12 == 0x11000
    assert parsed.body == bytes.fromhex(
        "380200c012345678000000000000000000000001"
    )


def test_hcnetsdk_command_port_control_template_strips_session_bound_fields() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )
    first_frame = hcnetsdk_command_port_control_frame(
        session_id=bytes.fromhex("71f872b7"),
        auth_seed=0x143D7840,
        command_id=0x11000,
        key=key,
        local_ip="192.0.2.56",
        body_tail=HCNETSDK_COMMAND_PORT_TEST_BODY_TAIL,
    )
    second_frame = hcnetsdk_command_port_control_frame(
        session_id=HCNETSDK_COMMAND_PORT_TEST_SESSION_ID,
        auth_seed=0x143D7840,
        command_id=0x11000,
        key=key,
        local_ip="192.0.2.44",
        body_tail=HCNETSDK_COMMAND_PORT_TEST_BODY_TAIL,
    )

    first_template = hcnetsdk_command_port_control_template_from_frame(
        first_frame,
        name="capability",
    )
    second_template = hcnetsdk_command_port_control_template_from_frame(second_frame)

    assert isinstance(first_template, HcNetSdkCommandPortControlTemplate)
    assert first_template.name == "capability"
    assert first_template.command_id == 0x11000
    assert first_template.body_tail == HCNETSDK_COMMAND_PORT_TEST_BODY_TAIL
    assert first_template.body_tail == second_template.body_tail


def test_hcnetsdk_command_port_control_template_rebuilds_native_frame() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )
    template = hcnetsdk_command_port_control_template_from_frame(
        bytes.fromhex(
            "0000002063000000bbd883cc00111050030012ac71f872b70000000000000000"
        ),
        addend=0x71F872B9,
    )

    assert template.to_frame(
        session_id=bytes.fromhex("71f872b7"),
        auth_seed=0x143D7840,
        key=key,
        local_ip="172.18.0.3",
    ) == bytes.fromhex(
        "0000002063000000bbd883cc00111050030012ac71f872b70000000000000000"
    )


def test_hcnetsdk_command_port_control_template_infers_session_relative_addend() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )
    template = hcnetsdk_command_port_control_template_from_frame(
        bytes.fromhex(
            "0000002063000000bbd883cc00111050030012ac71f872b70000000000000000"
        ),
        auth_seed=0x143D7840,
        key=key,
    )
    new_session_id = bytes.fromhex("12345678")

    assert template.addend_delta == 2
    assert template.to_frame(
        session_id=new_session_id,
        auth_seed=0x143D7840,
        key=key,
        local_ip="192.0.2.56",
    ) == hcnetsdk_command_port_control_frame(
        session_id=new_session_id,
        auth_seed=0x143D7840,
        command_id=0x111050,
        key=key,
        local_ip="192.0.2.56",
        addend=0x1234567A,
    )


def test_hcnetsdk_command_port_control_template_can_refresh_play_login_date() -> None:
    stale_tail = bytearray(148)
    stale_tail[36:48] = bytes.fromhex("000007ea000000050000001f")
    stale_tail[60:84] = bytes.fromhex(
        "000007ea000000050000001f000000120000002200000038"
    )

    patched = hcnetsdk_command_port_play_login_body_tail_for_today(
        bytes(stale_tail),
        today=date(2026, 6, 13),
    )

    assert patched[36:48] == bytes.fromhex("000007ea000000060000000d")
    assert patched[60:84] == bytes.fromhex(
        "000007ea000000060000000d000000170000003b0000003b"
    )


def test_hcnetsdk_command_port_control_template_renders_dynamic_play_login_tail() -> None:
    key = bytes.fromhex(
        "3630343531663636393865353862623134313139323936386361333030663431"
    )
    stale_tail = bytearray(148)
    stale_tail[36:48] = bytes.fromhex("000007ea000000050000001f")
    stale_tail[60:84] = bytes.fromhex(
        "000007ea000000050000001f000000120000002200000038"
    )
    template = HcNetSdkCommandPortControlTemplate(
        command_id=0x111040,
        body_tail=bytes(stale_tail),
        addend_delta=4,
        body_tail_transform="play_login_today",
    )

    parsed = parse_hcnetsdk_tcp_frame(
        template.to_frame(
            session_id=bytes.fromhex("12345678"),
            auth_seed=0x143D7840,
            key=key,
            local_ip="192.0.2.56",
        )
    )

    today = date.today()
    assert parsed.body[16 + 36 : 16 + 48] == (
        today.year.to_bytes(4, "big")
        + today.month.to_bytes(4, "big")
        + today.day.to_bytes(4, "big")
    )
    assert parsed.body[16 + 72 : 16 + 84] == bytes.fromhex(
        "000000170000003b0000003b"
    )


def test_hcnetsdk_command_port_control_template_rejects_conflicting_addends() -> None:
    with pytest.raises(PyEzvizError, match="addend"):
        HcNetSdkCommandPortControlTemplate(
            command_id=0x11000,
            addend=1,
            addend_delta=2,
        )


def test_hcnetsdk_command_port_control_template_rejects_non_control_frame() -> None:
    with pytest.raises(PyEzvizError, match="0x63"):
        hcnetsdk_command_port_control_template_from_frame(
            build_hcnetsdk_tcp_frame(b"\x00" * 16, field_4=0x5A000000)
        )


def test_hcnetsdk_command_port_client_runs_generated_login() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    encrypted_challenge = PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge)
    first_response = build_hcnetsdk_tcp_frame(encrypted_challenge + seed)
    second_response_body = (
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID
        + b"CS-CV310-A0-1B2WFR0120200927CCRRE87288805\x00"
    )
    second_response = build_hcnetsdk_tcp_frame(
        second_response_body,
        field_4=0x10A24BF1,
    )
    sock = _FakeSocket([first_response, second_response])

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == HCNETSDK_COMMAND_PORT_TEST_TIMEOUT
        return sock

    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        timeout=HCNETSDK_COMMAND_PORT_TEST_TIMEOUT,
        socket_factory=socket_factory,
    )

    session = client.login(
        password=b"123456",
        local_ip="192.0.2.56",
        rsa_key=rsa_key,
    )

    assert isinstance(session, HcNetSdkCommandPortLoginSession)
    assert session.session_id == HCNETSDK_COMMAND_PORT_TEST_SESSION_ID
    assert session.auth_seed == 0x10A24BF1
    assert session.serial == "CS-CV310-A0-1B2WFR0120200927CCRRE87288805"
    assert session.challenge == challenge
    assert session.password_seed == seed
    assert len(sock.sent) == 2
    assert parse_hcnetsdk_tcp_frame(sock.sent[0]).header.total_length == 224
    assert parse_hcnetsdk_tcp_frame(sock.sent[1]).header.total_length == 84


def test_hcnetsdk_device_ability_command_port_template_matches_native_tail() -> None:
    request = ezviz_lan_audio_video_compress_info_ability_request(42, 1)
    template = hcnetsdk_device_ability_command_port_template(request)

    assert hcnetsdk_device_ability_command_port_body_tail(request) == (
        int(HcNetSdkAbility.DEVICE_ENCODE_ALL_V20).to_bytes(4, "big")
        + ezviz_lan_audio_video_compress_info_input(1)
    )
    assert template.command_id == 0x11000
    assert template.addend_delta == 0
    assert template.name == HCNETSDK_GET_DEVICE_ABILITY
    assert template.body_tail.startswith(bytes.fromhex("00000008"))


def test_hcnetsdk_command_port_response_payload_strips_text_padding() -> None:
    empty_response = build_hcnetsdk_tcp_frame(b"\x00\x00ignored\x00")
    json_response = build_hcnetsdk_tcp_frame(b"\x00\x00{\"statusCode\":1}\x00tail")
    xml_response = build_hcnetsdk_tcp_frame(b"\x00\xff<BasicCapability/>\x00")
    json_before_xml_marker_response = build_hcnetsdk_tcp_frame(
        b"\x00" + COMMAND_PORT_JSON_WITH_XML_MARKER_OUTPUT + b"\x00tail"
    )
    json_after_binary_xml_marker_response = build_hcnetsdk_tcp_frame(
        b"\x00<\xff\x00{\"statusCode\":1}\x00tail"
    )

    assert hcnetsdk_command_port_response_payload(empty_response) == (
        COMMAND_PORT_EMPTY_OUTPUT
    )
    assert hcnetsdk_command_port_response_payload(json_response) == (
        COMMAND_PORT_JSON_STATUS_OUTPUT
    )
    assert hcnetsdk_command_port_response_payload(xml_response) == (
        COMMAND_PORT_BASIC_ABILITY_OUTPUT
    )
    assert hcnetsdk_command_port_response_payload(
        json_before_xml_marker_response
    ) == COMMAND_PORT_JSON_WITH_XML_MARKER_OUTPUT
    assert hcnetsdk_command_port_response_payload(
        json_after_binary_xml_marker_response
    ) == COMMAND_PORT_JSON_STATUS_OUTPUT


def test_hcnetsdk_command_port_execute_template_uses_fresh_control_socket() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    first_response = build_hcnetsdk_tcp_frame(
        PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
    )
    second_response = build_hcnetsdk_tcp_frame(
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
        field_4=0x10A24BF1,
    )
    output = b"<BasicCapability><SDNum>1</SDNum></BasicCapability>"
    command_response = build_hcnetsdk_tcp_frame(b"\x00\x00" + output + b"\x00")
    login_sock = _FakeSocket([first_response, second_response])
    control_sock = _FakeSocket([command_response])
    sockets = [login_sock, control_sock]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == HCNETSDK_COMMAND_PORT_TEST_TIMEOUT
        return sockets.pop(0)

    request = ezviz_lan_record_ability_request(42)
    response = hcnetsdk_command_port_execute_template(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        hcnetsdk_device_ability_command_port_template(request),
        local_ip="192.0.2.56",
        timeout=HCNETSDK_COMMAND_PORT_TEST_TIMEOUT,
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    sent_control = parse_hcnetsdk_tcp_frame(control_sock.sent[0])

    assert isinstance(response, HcNetSdkCommandPortControlResponse)
    assert response.output == output
    assert response.text == output.decode()
    assert len(login_sock.sent) == 2
    assert len(control_sock.sent) == 1
    assert login_sock.closed is True
    assert control_sock.closed is True
    assert sent_control.header.field_12 == 0x11000
    assert sent_control.body[16:] == hcnetsdk_device_ability_command_port_body_tail(
        request
    )


def test_hcnetsdk_get_device_ability_command_port_wraps_executor() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    sockets = [
        _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        ),
        _FakeSocket([build_hcnetsdk_tcp_frame(COMMAND_PORT_RECORD_ABILITY_OUTPUT)]),
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    output = hcnetsdk_get_device_ability_command_port(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        ezviz_lan_record_ability_request(42),
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    assert output == COMMAND_PORT_RECORD_ABILITY_OUTPUT


def test_hcnetsdk_pure_python_client_wraps_device_ability_and_stdxml() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    first_login_response = build_hcnetsdk_tcp_frame(
        PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
    )
    second_login_response = build_hcnetsdk_tcp_frame(
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
        field_4=0x10A24BF1,
    )
    sockets = [
        _FakeSocket([first_login_response, second_login_response]),
        _FakeSocket([build_hcnetsdk_tcp_frame(b"\x00<RecordAbility/>")]),
        _FakeSocket([first_login_response, second_login_response]),
        _FakeSocket([build_hcnetsdk_tcp_frame(b"\x00\x00\x12\x98")]),
        _FakeSocket([first_login_response, second_login_response]),
        _FakeSocket([build_hcnetsdk_tcp_frame(b'{"servicesSwitch":{"web":1}}')]),
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")
    client = HcNetSdkPurePythonClient(
        endpoint,
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    stdxml_request = ezviz_lan_services_switch_get_config()
    stdxml_template = hcnetsdk_stdxml_config_command_port_template(
        stdxml_request,
        command_id=0x12345,
        body_prefix=b"TRACE:",
    )

    assert client.device_ability(ezviz_lan_record_ability_request(42)) == (
        COMMAND_PORT_RECORD_ABILITY_OUTPUT
    )
    assert client.dvr_config(ezviz_lan_hd_config_request(42)) == (
        COMMAND_PORT_HD_CONFIG_OUTPUT
    )
    stdxml_response = client.stdxml_config(stdxml_request, stdxml_template)
    assert stdxml_response == HcNetSdkStdXmlConfigResponse(
        succeeded=True,
        output=b'{"servicesSwitch":{"web":1}}',
        returned_xml_size=len(b'{"servicesSwitch":{"web":1}}'),
    )
    assert stdxml_response.json() == {"servicesSwitch": {"web": 1}}


@pytest.mark.parametrize(
    ("output", "expected", "error"),
    [
        (
            b'{"Capabilities":{"SystemCap":{"ServicesSwitchCap":{"isSupportServicesSwitch":1,'
            b'"isSupportRTSP":1,"isSupportUPNP":0,"isSupportWEB":0,"isSupportHikSDK":1},'
            b'"HardwareCap":{}},"ImageCap":{}}}',
            {
                "SystemCap": {
                    "ServicesSwitchCap": {
                        "isSupportServicesSwitch": 1,
                        "isSupportRTSP": 1,
                        "isSupportUPNP": 0,
                        "isSupportWEB": 0,
                        "isSupportHikSDK": 1,
                    },
                    "HardwareCap": {},
                },
                "ImageCap": {},
            },
            None,
        ),
        (b'{"Capabilities":{"NewCap":{"unknownFlag":0}}}', {"NewCap": {"unknownFlag": 0}}, None),
        (b'{"Capabilities":{}}', {}, None),
        (b"", None, "capability read failed"),
        (b"not json", None, "Invalid HCNetSDK STDXML response JSON"),
        (b'{"statusCode":4}', None, "lacks a Capabilities object"),
        (b'{"Capabilities":[]}', None, "lacks a Capabilities object"),
        (b'{"statusCode":4,"Capabilities":{}}', None, "capability read failed"),
        (b'{"statusCode":true,"Capabilities":{}}', None, "capability read failed"),
        (b'{"statusCode":1,"Capabilities":{}}', {}, None),
    ],
)
def test_ipc_capabilities_uses_json_get_only(
    output: bytes,
    expected: dict[str, Any] | None,
    error: str | None,
) -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    login = _FakeSocket(
        [
            build_hcnetsdk_tcp_frame(
                PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + b"s" * 64
            ),
            build_hcnetsdk_tcp_frame(
                HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00", field_4=0x10A24BF1
            ),
        ]
    )
    control = _FakeSocket([build_hcnetsdk_tcp_frame(output)])
    sockets = [login, control]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"example",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    if error is None:
        assert client.ipc_capabilities() == expected
    else:
        with pytest.raises(PyEzvizError, match=error):
            client.ipc_capabilities()
    assert not sockets
    [request] = control.sent
    assert parse_hcnetsdk_tcp_frame(request).body[
        16:
    ] == hcnetsdk_stdxml_config_command_port_body_tail(
        "GET /ISAPI/EZVIZ/IPC/capabilities?format=json\r\n"
    )


def test_hcnetsdk_pure_python_client_wraps_ability_convenience_parsers() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    first_login_response = build_hcnetsdk_tcp_frame(
        PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
    )
    second_login_response = build_hcnetsdk_tcp_frame(
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
        field_4=0x10A24BF1,
    )
    access_xml = (
        b"<AccessProtocolAbility><channelNO>1</channelNO><EzvizParam>"
        b'<enable opt="true"/><deviceStatus opt="offline,online"/>'
        b'<allowRedirect opt="1"/><domainLen min="3" max="32"/>'
        b"</EzvizParam></AccessProtocolAbility>"
    )
    video_xml = (
        b"<VideoPicAbility><channelNO>2</channelNO><OSD>"
        b"<ChannelName><enabled>true</enabled></ChannelName>"
        b"<Week><enabled>true</enabled></Week>"
        b'<OSDType opt="YMD,MDY"/><OSDAttrib opt="1,2"/>'
        b'<OSDHourType opt="24Hour"/></OSD>'
        b"<MotionDetection><Grid><VideoFormatP>"
        b"<rowGranularity>18</rowGranularity>"
        b"<columnGranularity>22</columnGranularity>"
        b"</VideoFormatP></Grid></MotionDetection></VideoPicAbility>"
    )
    audio_video_xml = (
        b"<AudioVideoCompressInfo><VideoCompressInfo><ChannelList>"
        b"<ChannelEntry><ChannelNumber>1</ChannelNumber><MainChannel>"
        b"<VideoResolutionList><VideoResolutionEntry><Index>2</Index>"
        b"<VideoFrameRate>25</VideoFrameRate>"
        b"<VideoBitrate><Min>64</Min><Max>2048</Max></VideoBitrate>"
        b"</VideoResolutionEntry></VideoResolutionList>"
        b"</MainChannel><SubChannelList><SubChannelEntry><index>1</index>"
        b"<VideoResolutionList><VideoResolutionEntry><Index>9</Index>"
        b"<VideoFrameRate>15</VideoFrameRate>"
        b"<VideoBitrate><Min>32</Min><Max>512</Max></VideoBitrate>"
        b"</VideoResolutionEntry></VideoResolutionList>"
        b"</SubChannelEntry></SubChannelList></ChannelEntry>"
        b"</ChannelList></VideoCompressInfo></AudioVideoCompressInfo>"
    )
    access_control = _FakeSocket([build_hcnetsdk_tcp_frame(b"\x00" + access_xml)])
    video_control = _FakeSocket([build_hcnetsdk_tcp_frame(b"\x00" + video_xml)])
    audio_video_control = _FakeSocket(
        [build_hcnetsdk_tcp_frame(b"\x00" + audio_video_xml)]
    )
    sockets = [
        _FakeSocket([first_login_response, second_login_response]),
        access_control,
        _FakeSocket([first_login_response, second_login_response]),
        video_control,
        _FakeSocket([first_login_response, second_login_response]),
        audio_video_control,
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    access = client.access_protocol_ability(channel=1)
    video = client.video_pic_ability(channel=2)
    audio_video = client.audio_video_compress_info(channel=1)
    access_request = ezviz_lan_access_protocol_ability_request(1, 1)
    video_request = ezviz_lan_video_pic_ability_request(1, 2)
    audio_video_request = ezviz_lan_audio_video_compress_info_ability_request(1, 1)
    access_sent = parse_hcnetsdk_tcp_frame(access_control.sent[0])
    video_sent = parse_hcnetsdk_tcp_frame(video_control.sent[0])
    audio_video_sent = parse_hcnetsdk_tcp_frame(audio_video_control.sent[0])

    assert access.domain_length_max == 32
    assert access.device_status_option_list == ("offline", "online")
    assert video.channel_no == "2"
    assert video.channel_name_enabled is True
    assert video.motion_grid_column_granularity == 22
    assert audio_video.success is True
    assert audio_video.supports_sub_stream is True
    assert audio_video.video_channels[0].main_stream is not None
    assert audio_video.video_channels[0].main_stream.resolution_indexes == (2,)
    assert audio_video.video_channels[0].sub_streams[0].index == 1
    assert access_sent.body[16:] == hcnetsdk_device_ability_command_port_body_tail(
        access_request
    )
    assert video_sent.body[16:] == hcnetsdk_device_ability_command_port_body_tail(
        video_request
    )
    assert audio_video_sent.body[16:] == hcnetsdk_device_ability_command_port_body_tail(
        audio_video_request
    )


def test_hcnetsdk_pure_python_client_wraps_safe_ability_helpers() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    first_login_response = build_hcnetsdk_tcp_frame(
        PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
    )
    second_login_response = build_hcnetsdk_tcp_frame(
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
        field_4=0x10A24BF1,
    )
    response_xmls = (
        b"<DeviceAbility><SoftwareCapability>"
        b"<MaxPreviewNum>4</MaxPreviewNum><PtzSupport>1</PtzSupport>"
        b"</SoftwareCapability><HardwareCapability>"
        b"<SDNum>1</SDNum><HardDiskNum>0</HardDiskNum>"
        b"</HardwareCapability></DeviceAbility>",
        b"<RecordAbility><PlayConvert><VideoResolutionList>"
        b"<VideoResolutionEntry><Index>3</Index>"
        b"<VideoFrameRate>15,25</VideoFrameRate>"
        b"<VideoBitrate><Range>128,256,512</Range></VideoBitrate>"
        b"</VideoResolutionEntry></VideoResolutionList></PlayConvert>"
        b"</RecordAbility>",
        b"<PTZAbility>"
        b'<controlType opt="UP,DOWN,LEFT,RIGHT"/>'
        b"<Mirror><Range>0,1</Range></Mirror>"
        b"</PTZAbility>",
    )
    controls = tuple(
        _FakeSocket([build_hcnetsdk_tcp_frame(b"\x00" + xml)])
        for xml in response_xmls
    )
    sockets: list[_FakeSocket] = []
    for control in controls:
        sockets.extend(
            [
                _FakeSocket([first_login_response, second_login_response]),
                control,
            ]
        )

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    soft_hardware = client.soft_hardware_ability()
    playback = client.playback_convert_ability()
    ptz = client.ptz_ability(channel=1)
    requests = (
        ezviz_lan_soft_hardware_ability_request(1),
        ezviz_lan_record_ability_request(1),
        ezviz_lan_ptz_ability_request(1, 1),
    )
    sent_bodies = tuple(
        parse_hcnetsdk_tcp_frame(control.sent[0]).body for control in controls
    )

    assert soft_hardware.success is True
    assert soft_hardware.max_preview_num == 4
    assert playback.resolutions[0].frame_rates == (15, 25)
    assert ptz.control_type_options == ("UP", "DOWN", "LEFT", "RIGHT")
    assert all(
        sent[16:] == hcnetsdk_device_ability_command_port_body_tail(request)
        for sent, request in zip(sent_bodies, requests, strict=True)
    )


def test_hcnetsdk_pure_python_client_wraps_ipc_front_parameter_ability() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    first_login_response = build_hcnetsdk_tcp_frame(
        PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
    )
    second_login_response = build_hcnetsdk_tcp_frame(
        HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
        field_4=0x10A24BF1,
    )
    front_parameter_xml = (
        b"<CAMERAPARA><BrightnessLevel><Min>0</Min><Max>100</Max>"
        b"<Default>50</Default></BrightnessLevel>"
        b"<ContrastLevel><Min>0</Min><Max>100</Max></ContrastLevel>"
        b"<Mirror><Range>0,1,2,3</Range></Mirror></CAMERAPARA>"
    )
    front_parameter_control = _FakeSocket(
        [build_hcnetsdk_tcp_frame(b"\x00" + front_parameter_xml)]
    )
    image_display_control = _FakeSocket(
        [build_hcnetsdk_tcp_frame(b"\x00" + front_parameter_xml)]
    )
    sockets = [
        _FakeSocket([first_login_response, second_login_response]),
        front_parameter_control,
        _FakeSocket([first_login_response, second_login_response]),
        image_display_control,
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    front_parameter = client.ipc_front_parameter_ability()
    image_display = client.image_display_param_ability()
    front_parameter_request = ezviz_lan_ipc_front_parameter_ability_request(1)
    front_parameter_sent = parse_hcnetsdk_tcp_frame(front_parameter_control.sent[0])
    image_display_sent = parse_hcnetsdk_tcp_frame(image_display_control.sent[0])

    assert front_parameter.success is True
    assert front_parameter.brightness_level.default == 50
    assert front_parameter.mirror_options == ("0", "1", "2", "3")
    assert image_display.contrast_level.maximum == 100
    assert (
        front_parameter_sent.body[16:]
        == hcnetsdk_device_ability_command_port_body_tail(front_parameter_request)
    )
    assert (
        image_display_sent.body[16:]
        == hcnetsdk_device_ability_command_port_body_tail(front_parameter_request)
    )


def test_hcnetsdk_pure_python_client_dvr_config_convenience_parsers() -> None:  # noqa: PLR0915
    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
    )
    ap_entry = (
        b"HomeWifi-2G".ljust(36, b"\x00")
        + (4).to_bytes(4, "big")
        + (11).to_bytes(4, "big")
        + (84).to_bytes(4, "big")
        + (150).to_bytes(4, "big")
    )
    camera_param = (
        (152).to_bytes(4, "big")
        + b"2342"
        + b"\x33"
        + b"\x00" * 143
    )
    compression = _compression_config_v30_payload()
    time_config = b"".join(
        value.to_bytes(4, "big")
        for value in (2026, 6, 21, 15, 47, 8)
    )
    ntp_config = (
        b"time.example.net".ljust(64, b"\x00")
        + (60).to_bytes(2, "big")
        + b"\x01\x02\x1e\x00"
        + (123).to_bytes(2, "big")
        + b"\x00" * 8
    )
    device_config = bytearray(180)
    device_config[0:4] = (180).to_bytes(4, "big")
    device_config[4:36] = b"ExampleCam".ljust(32, b"\x00")
    device_config[36:40] = (88).to_bytes(4, "big")
    device_config[40:44] = (1).to_bytes(4, "big")
    device_config[44:92] = b"SERIAL123".ljust(48, b"\x00")
    device_config[92:96] = (84082688).to_bytes(4, "big")
    device_config[96:100] = (1575691).to_bytes(4, "big")
    device_config[100:104] = (458752).to_bytes(4, "big")
    device_config[104:108] = (132319761).to_bytes(4, "big")
    device_config[112:116] = (2).to_bytes(4, "big")
    device_config[120] = 1
    device_config[122] = 1
    device_config[124] = 1
    device_config[125] = 1
    device_config[130] = 1
    device_config[138:140] = (31).to_bytes(2, "big")
    device_config[140:164] = b"IPC".ljust(24, b"\x00")
    record_config = _record_config_v30_payload()
    net_config = _net_config_v30_payload()
    wifi_config = (236).to_bytes(4, "big") + bytes(range(1, 236))
    access_config = _ezviz_access_config_payload()
    user_config = _user_config_v30_payload()
    outputs = {
        HcNetSdkDvrCommand.GET_HD_CFG: (4760).to_bytes(4, "big") + b"\x00" * 4756,
        HcNetSdkDvrCommand.GET_AP_INFO_LIST: (
            (60).to_bytes(4, "big") + (1).to_bytes(4, "big") + ap_entry
        ),
        HcNetSdkDvrCommand.GET_TIME_CFG: time_config,
        HcNetSdkDvrCommand.GET_NTP_CFG: ntp_config,
        HcNetSdkDvrCommand.GET_DEVICE_CFG_V40: bytes(device_config),
        HcNetSdkDvrCommand.GET_NET_CFG: net_config,
        HcNetSdkDvrCommand.GET_RECORD_CFG_V30: record_config,
        HcNetSdkDvrCommand.GET_CAMERA_PARAM_CFG: camera_param,
        HcNetSdkDvrCommand.GET_WIFI_CONNECT_STATUS: (
            (12).to_bytes(4, "big") + b"\x01\x00\x00\x00" + (7).to_bytes(4, "big")
        ),
        HcNetSdkDvrCommand.GET_AUDIO_INPUT_PARAM: bytes.fromhex("0050000000000000"),
        HcNetSdkDvrCommand.GET_AUDIOOUT_VOLUME: (
            (8).to_bytes(4, "big") + b"\x50\x00\x00\x00"
        ),
        HcNetSdkDvrCommand.GET_COMPRESSION_CFG_V30: compression,
        HcNetSdkDvrCommand.GET_PIC_CFG_V30: _packed_picture_payload(b"Legacy"),
        HcNetSdkDvrCommand.GET_PIC_CFG_V40: _packed_picture_payload(b"Front"),
        HcNetSdkDvrCommand.GET_WIFI_CFG: wifi_config,
        HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG: access_config,
        HcNetSdkDvrCommand.GET_USER_CFG_V30: user_config,
    }
    requests: list[HcNetSdkDvrConfigRequest] = []

    def fake_dvr_config(
        request: HcNetSdkDvrConfigRequest,
        *,
        command_id: int | None = None,
        body_tail: bytes | None = None,
    ) -> bytes:
        assert command_id is None
        assert body_tail is None
        requests.append(request)
        return outputs[HcNetSdkDvrCommand(request.command)]

    client.dvr_config = fake_dvr_config  # type: ignore[method-assign]

    assert client.hd_config().declared_size == 4760
    assert client.wifi_ap_info_list()[0].ssid == "HomeWifi-2G"
    assert client.time_config() == HcNetSdkTime(2026, 6, 21, 15, 47, 8)
    assert client.ntp_config().ntp_port == 123
    assert client.device_config_v40().channel_count == 1
    assert client.net_config_v30().ethernet[0].ip_address == "192.0.2.10"
    assert client.record_config_v30().schedule[0][0].start_hour == 8
    assert client.camera_param_config().brightness == 50
    assert client.wifi_connect_status().error_code == 7
    assert client.audio_input_param().volume == 80
    assert client.audioout_volume().volume == 80
    parsed_compression = client.compression_config()
    assert parsed_compression.video_bitrate == 23
    assert parsed_compression.video_encoding_type == 1
    assert parsed_compression.network is not None
    assert parsed_compression.network.video_bitrate == 26
    parsed_picture = client.picture_config()
    assert parsed_picture.channel_name == "Front"
    assert parsed_picture.show_osd == 1
    parsed_picture_v30 = client.picture_config_v30()
    assert parsed_picture_v30.channel_name == "Legacy"
    assert parsed_picture_v30.show_osd == 1
    assert client.wifi_config_summary().structure == "NET_DVR_WIFI_CFG"
    assert (
        client.ezviz_access_config_summary().structure
        == "NET_DVR_EZVIZ_ACCESS_CFG"
    )
    assert client.ezviz_access_config().domain_name == "dev.ezvizlife.com"
    assert client.user_config_v30_summary().structure == "NET_DVR_USER_V30"
    decoded_user_config = client.user_config_v30()
    assert decoded_user_config.active_users[0].username == "admin"
    assert decoded_user_config.active_users[0].password == "fixture-pass"
    assert [request.command for request in requests] == [
        HcNetSdkDvrCommand.GET_HD_CFG,
        HcNetSdkDvrCommand.GET_AP_INFO_LIST,
        HcNetSdkDvrCommand.GET_TIME_CFG,
        HcNetSdkDvrCommand.GET_NTP_CFG,
        HcNetSdkDvrCommand.GET_DEVICE_CFG_V40,
        HcNetSdkDvrCommand.GET_NET_CFG,
        HcNetSdkDvrCommand.GET_RECORD_CFG_V30,
        HcNetSdkDvrCommand.GET_CAMERA_PARAM_CFG,
        HcNetSdkDvrCommand.GET_WIFI_CONNECT_STATUS,
        HcNetSdkDvrCommand.GET_AUDIO_INPUT_PARAM,
        HcNetSdkDvrCommand.GET_AUDIOOUT_VOLUME,
        HcNetSdkDvrCommand.GET_COMPRESSION_CFG_V30,
        HcNetSdkDvrCommand.GET_PIC_CFG_V40,
        HcNetSdkDvrCommand.GET_PIC_CFG_V30,
        HcNetSdkDvrCommand.GET_WIFI_CFG,
        HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG,
        HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG,
        HcNetSdkDvrCommand.GET_USER_CFG_V30,
        HcNetSdkDvrCommand.GET_USER_CFG_V30,
    ]
    with pytest.raises(PyEzvizError, match="channel 1"):
        client.camera_param_config(channel=2)


def test_hcnetsdk_stdxml_config_command_port_body_tail_matches_native_trace() -> None:
    request = hcnetsdk_stdxml_config_request(HCNETSDK_EZVIZ_SERVICES_SWITCH_GET)
    request_bytes = HCNETSDK_EZVIZ_SERVICES_SWITCH_GET.encode()

    tail = hcnetsdk_stdxml_config_command_port_body_tail(request)

    assert tail == b"".join(
        (
            b"\x00" * HCNETSDK_STDXML_COMMAND_PORT_EXTRA_RESERVED_SIZE,
            (
                HCNETSDK_STDXML_COMMAND_PORT_PREFIX_SIZE + len(request_bytes)
            ).to_bytes(4, "big"),
            len(request_bytes).to_bytes(4, "big"),
            HCNETSDK_STDXML_COMMAND_PORT_FLAGS,
            request_bytes,
        )
    )


def test_hcnetsdk_stdxml_config_command_port_template_uses_native_trace() -> None:
    request = hcnetsdk_stdxml_config_request(STDXML_TEST_REQUEST)
    template = hcnetsdk_stdxml_config_command_port_template(
        request,
        name="stdxml",
    )
    traced_template = hcnetsdk_stdxml_config_command_port_template(
        request,
        command_id=0x22222,
        body_prefix=b"PREFIX:",
        name="explicit-trace",
    )

    assert template.command_id == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert template.name == "stdxml"
    assert template.body_tail == hcnetsdk_stdxml_config_command_port_body_tail(
        request
    )
    assert traced_template.command_id == 0x22222
    assert traced_template.name == "explicit-trace"
    assert traced_template.body_tail == b"PREFIX:" + STDXML_TEST_REQUEST
    with pytest.raises(PyEzvizError, match="command id"):
        hcnetsdk_stdxml_config_command_port_template(request, command_id=-1)


def test_hcnetsdk_stdxml_config_command_port_from_trace_builds_template() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    login_sock = _FakeSocket(
        [
            build_hcnetsdk_tcp_frame(
                PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
            ),
            build_hcnetsdk_tcp_frame(
                HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                field_4=0x10A24BF1,
            ),
        ]
    )
    control_sock = _FakeSocket([build_hcnetsdk_tcp_frame(STDXML_TEST_STATUS)])
    sockets = [login_sock, control_sock]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    response = hcnetsdk_stdxml_config_command_port_from_trace(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        STDXML_TEST_REQUEST,
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    sent_control = parse_hcnetsdk_tcp_frame(control_sock.sent[0])

    assert response.succeeded is True
    assert response.json() == {"statusCode": 1}
    assert sent_control.header.field_12 == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert sent_control.body[16:] == hcnetsdk_stdxml_config_command_port_body_tail(
        STDXML_TEST_REQUEST
    )


def test_hcnetsdk_stdxml_isapi_command_port_builds_generic_requests() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    get_output = b'{"enabled":true}'
    put_status = b'{"statusCode":1}'

    def login_socket() -> _FakeSocket:
        return _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        )

    control_get = _FakeSocket([build_hcnetsdk_tcp_frame(get_output)])
    control_put = _FakeSocket([build_hcnetsdk_tcp_frame(put_status)])
    sockets = [login_socket(), control_get, login_socket(), control_put]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")
    get_response = hcnetsdk_stdxml_isapi_command_port(
        endpoint,
        b"123456",
        "GET",
        "/ISAPI/System/example?format=json",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    put_response = hcnetsdk_stdxml_isapi_command_port(
        endpoint,
        b"123456",
        "PUT",
        "/ISAPI/System/example?format=json",
        {"enabled": False},
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    expected_get = hcnetsdk_stdxml_config_command_port_body_tail(
        "GET /ISAPI/System/example?format=json\r\n"
    )
    expected_put = hcnetsdk_stdxml_config_command_port_body_tail(
        'PUT /ISAPI/System/example?format=json\r\n{"enabled":false}\r\n'
    )

    assert get_response.output == get_output
    assert put_response.json() == {"statusCode": 1}
    assert parse_hcnetsdk_tcp_frame(control_get.sent[0]).body[16:] == expected_get
    assert parse_hcnetsdk_tcp_frame(control_put.sent[0]).body[16:] == expected_put


def test_ezviz_lan_services_switch_command_port_helpers_preserve_values() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    current = b'{"servicesSwitch":{"rtsp":1,"upnp":1,"web":0,"hiksdk":1}}'
    status = b'{"statusCode":1}'

    def login_socket() -> _FakeSocket:
        return _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        )

    control_get = _FakeSocket([build_hcnetsdk_tcp_frame(current)])
    control_state = _FakeSocket([build_hcnetsdk_tcp_frame(current)])
    control_set_get = _FakeSocket([build_hcnetsdk_tcp_frame(current)])
    control_set_put = _FakeSocket([build_hcnetsdk_tcp_frame(status)])
    sockets = [
        login_socket(),
        control_get,
        login_socket(),
        control_state,
        login_socket(),
        control_set_get,
        login_socket(),
        control_set_put,
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")
    raw_response = ezviz_lan_services_switch_get_command_port(
        endpoint,
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    state = ezviz_lan_services_switch_state_command_port(
        endpoint,
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    set_response = ezviz_lan_services_switch_set_command_port(
        endpoint,
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
        web=True,
    )

    expected_get = hcnetsdk_stdxml_config_command_port_body_tail(
        HCNETSDK_EZVIZ_SERVICES_SWITCH_GET
    )
    expected_put = hcnetsdk_stdxml_config_command_port_body_tail(
        HCNETSDK_EZVIZ_SERVICES_SWITCH_PUT
        + '{"servicesSwitch":{"rtsp":1,"upnp":1,"web":1,"hiksdk":1}}'
        + "\r\n"
    )
    sent_get = parse_hcnetsdk_tcp_frame(control_get.sent[0])
    sent_state = parse_hcnetsdk_tcp_frame(control_state.sent[0])
    sent_set_get = parse_hcnetsdk_tcp_frame(control_set_get.sent[0])
    sent_set_put = parse_hcnetsdk_tcp_frame(control_set_put.sent[0])

    assert raw_response.output == current
    assert state.web == 0
    assert state.rtsp == 1
    assert set_response.succeeded is True
    assert set_response.json() == {"statusCode": 1}
    assert sent_get.header.field_12 == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert sent_state.header.field_12 == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert sent_set_get.header.field_12 == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert sent_set_put.header.field_12 == HCNETSDK_STDXML_COMMAND_PORT_COMMAND_ID
    assert sent_get.body[16:] == expected_get
    assert sent_state.body[16:] == expected_get
    assert sent_set_get.body[16:] == expected_get
    assert sent_set_put.body[16:] == expected_put


def test_hcnetsdk_pure_python_client_services_switch_methods() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    current = b'{"servicesSwitch":{"rtsp":1,"upnp":1,"web":0,"hiksdk":1}}'
    status = b'{"statusCode":1}'

    def login_socket() -> _FakeSocket:
        return _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        )

    control_state = _FakeSocket([build_hcnetsdk_tcp_frame(current)])
    control_set = _FakeSocket([build_hcnetsdk_tcp_frame(status)])
    control_isapi = _FakeSocket([build_hcnetsdk_tcp_frame(b'{"statusCode":1}')])
    sockets = [
        login_socket(),
        control_state,
        login_socket(),
        control_set,
        login_socket(),
        control_isapi,
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    state = client.services_switch_state()
    response = client.services_switch_set(
        {"servicesSwitch": {"rtsp": 1, "upnp": 1, "web": 0, "hiksdk": 1}},
        web=True,
    )
    isapi_response = client.stdxml_isapi_request(
        "PUT",
        "/ISAPI/System/example?format=json",
        {"enabled": True},
    )

    expected_get = hcnetsdk_stdxml_config_command_port_body_tail(
        HCNETSDK_EZVIZ_SERVICES_SWITCH_GET
    )
    expected_put = hcnetsdk_stdxml_config_command_port_body_tail(
        HCNETSDK_EZVIZ_SERVICES_SWITCH_PUT
        + '{"servicesSwitch":{"rtsp":1,"upnp":1,"web":1,"hiksdk":1}}'
        + "\r\n"
    )

    assert state.web == 0
    assert response.json() == {"statusCode": 1}
    assert isapi_response.json() == {"statusCode": 1}
    assert parse_hcnetsdk_tcp_frame(control_state.sent[0]).body[16:] == expected_get
    assert parse_hcnetsdk_tcp_frame(control_set.sent[0]).body[16:] == expected_put
    assert parse_hcnetsdk_tcp_frame(control_isapi.sent[0]).body[16:] == (
        hcnetsdk_stdxml_config_command_port_body_tail(
            'PUT /ISAPI/System/example?format=json\r\n{"enabled":true}\r\n'
        )
    )


def test_hcnetsdk_command_port_client_bootstraps_first_media() -> None:
    expected_timeout = 3.0
    request_1 = build_hcnetsdk_tcp_frame(b"login-1", field_4=90)
    request_2 = build_hcnetsdk_tcp_frame(b"play", field_4=99)
    response_1 = build_hcnetsdk_tcp_frame(b"ok-1", field_4=1)
    response_2 = build_hcnetsdk_tcp_frame(b"ok-2", field_4=1)
    prefix = b"preface"
    media_payload = b"\x80\x60\x00\x01" + (b"\x00" * 8) + b"\x00\x00\x01\xbaabc"
    media_frame = (
        prefix
        + b"\x24\x00"
        + (len(media_payload) + 4).to_bytes(2, "little")
        + media_payload
    )
    sock = _FakeSocket([response_1, response_2, media_frame])

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == expected_timeout
        return sock

    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        timeout=expected_timeout,
        socket_factory=socket_factory,
    )

    bootstrap = client.bootstrap_media_stream(
        [request_1, request_2],
        max_prefix_bytes=16,
    )

    assert sock.sent == [request_1, request_2]
    assert [exchange.response.body for exchange in bootstrap.exchanges if exchange.response] == [
        b"ok-1",
        b"ok-2",
    ]
    assert bootstrap.first_media is not None
    assert bootstrap.first_media.prefix == prefix
    assert bootstrap.first_media.frame.payload == media_payload


def test_hcnetsdk_command_port_shutdown_rejects_late_connect() -> None:
    connect_started = Event()
    release_connect = Event()
    sock = _FakeSocket([])
    errors: list[Exception] = []

    def socket_factory(_address: tuple[str, int], _timeout: float | None) -> _FakeSocket:
        connect_started.set()
        assert release_connect.wait(timeout=1.0)
        return sock

    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        socket_factory=socket_factory,
    )

    def connect() -> None:
        try:
            client.connect()
        except Exception as err:
            errors.append(err)

    thread = Thread(target=connect)
    thread.start()
    assert connect_started.wait(timeout=1.0)
    client.shutdown()
    release_connect.set()
    thread.join(timeout=1.0)

    assert not thread.is_alive()
    assert sock.closed is True
    assert len(errors) == 1
    assert isinstance(errors[0], PyEzvizError)
    with pytest.raises(PyEzvizError, match="shut down"):
        client.connect()


def test_hcnetsdk_command_port_media_read_restores_socket_timeout() -> None:
    expected_prefix = b"preface"
    expected_timeout = 3.0
    media_payload = b"\x80\x60\x00\x01" + (b"\x00" * 8) + b"\x00\x00\x01\xbaabc"
    media_frame = (
        expected_prefix
        + b"\x24\x00"
        + (len(media_payload) + 4).to_bytes(2, "little")
        + media_payload
    )
    sock = _FakeSocket([media_frame])
    sock.timeout = expected_timeout
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        timeout=expected_timeout,
        socket_factory=lambda _address, _timeout: sock,
    )

    frame = client.read_media_frame_after_prefix(
        max_prefix_bytes=16,
        timeout=1.0,
        monotonic=lambda: 10.0,
    )

    assert frame.prefix == expected_prefix
    assert frame.frame.payload == media_payload
    assert sock.timeout == expected_timeout
    assert sock.timeout_history[-1] == expected_timeout
    assert 1.0 in sock.timeout_history


def test_hcnetsdk_command_port_allows_keepalive_during_media_read() -> None:
    expected_timeout = 3.0
    keepalive = b"keepalive"
    read_started = Event()
    errors: list[Exception] = []
    media_payload = b"\x80\x60\x00\x01" + (b"\x00" * 8) + b"\x00\x00\x01\xbaabc"
    media_frame = (
        b"\x24\x00"
        + (len(media_payload) + 4).to_bytes(2, "little")
        + media_payload
    )
    client_sock, peer_sock = socket.socketpair()
    client_sock.settimeout(expected_timeout)
    peer_sock.settimeout(1.0)
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        timeout=expected_timeout,
        socket_factory=lambda _address, _timeout: client_sock,
    )

    def read_media() -> None:
        read_started.set()
        try:
            client.read_media_frame_after_prefix(timeout=1.0)
        except Exception as err:
            errors.append(err)

    reader = Thread(target=read_media)
    reader.start()
    assert read_started.wait(timeout=1.0)
    time.sleep(0.02)
    client.send_command_frame(keepalive, timeout=1.0)

    assert peer_sock.recv(len(keepalive)) == keepalive
    assert reader.is_alive()

    peer_sock.sendall(media_frame)
    reader.join(timeout=1.0)

    assert not reader.is_alive()
    assert errors == []
    assert client_sock.gettimeout() == expected_timeout
    client.close()
    peer_sock.close()


def test_hcnetsdk_command_port_write_obeys_deadline_under_backpressure() -> None:
    max_elapsed = 0.5
    client_sock, peer_sock = socket.socketpair()
    client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        timeout=5.0,
        socket_factory=lambda _address, _timeout: client_sock,
    )
    started_at = time.monotonic()

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="write"):
        client.send_command_frame(
            b"x" * (1024 * 1024),
            deadline=started_at + 0.02,
        )
    elapsed = time.monotonic() - started_at

    assert elapsed < max_elapsed
    client.close()
    peer_sock.close()


def test_ezviz_local_sdk_client_bootstraps_preview_and_first_media() -> None:
    pre_start_response = build_ezviz_local_sdk_frame(
        command=0x2014,
        body="<Response><Result>0</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    command_response = build_ezviz_local_sdk_frame(
        command=0x2012,
        body="<Response><Result>0</Result><Session>1</Session></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    stream_response = build_ezviz_local_sdk_frame(
        command=0x3106,
        body="<Response><Result>0</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    media_prefix = bytes.fromhex("01 00 01 01")
    media_payload = b"rtp-payload"
    command_sock = _FakeSocket([pre_start_response, command_response])
    stream_sock = _FakeSocket(
        [
            stream_response,
            media_prefix,
            bytes.fromhex("24 00"),
            len(media_payload).to_bytes(2, "big"),
            media_payload,
        ]
    )
    connect_calls: list[tuple[tuple[str, int], float | None]] = []

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        connect_calls.append((address, timeout))
        if address[1] == 9010:
            return command_sock
        return stream_sock

    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        timeout=3.0,
        socket_factory=socket_factory,
        iv_factory=lambda _size: LOCAL_SDK_SSL_IV,
    ) as client:
        result = client.bootstrap_preview(
            preview_body="<Request><OperationCode>0123456</OperationCode></Request>",
            stream_setup_body=STREAM_SETUP_BODY,
            pre_start_body="<Request/>",
            pre_start_sequence=27,
            preview_sequence=28,
            stream_setup_sequence=29,
            read_first_media=True,
        )

    assert connect_calls == [
        (("192.0.2.10", 9010), 3.0),
        (("192.0.2.10", 9020), 3.0),
    ]
    assert result.pre_start is not None
    assert result.pre_start.response.header.command == 0x2014
    assert result.preview.response.header.command == 0x2012
    assert result.stream_setup.response.header.command == 0x3106
    assert result.first_media is not None
    assert result.first_media.prefix == media_prefix
    assert result.first_media.frame.payload == media_payload

    pre_start_request = parse_ezviz_local_sdk_frame(command_sock.sent[0])
    preview_request = parse_ezviz_local_sdk_frame(command_sock.sent[1])
    stream_request = parse_ezviz_local_sdk_frame(stream_sock.sent[0])
    assert pre_start_request.header.command == EZVIZ_LOCAL_SDK_PRE_START_COMMAND
    assert pre_start_request.header.sequence == 27
    assert preview_request.header.command == EZVIZ_LOCAL_SDK_PREVIEW_COMMAND
    assert preview_request.header.sequence == 28
    assert stream_request.header.command == EZVIZ_LOCAL_SDK_STREAM_SETUP_COMMAND
    assert stream_request.header.sequence == 29
    assert stream_request.trailer == hashlib.md5(
        stream_request.body, usedforsecurity=False
    ).hexdigest().encode("ascii")
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        stream_request.body,
        key=device_info.key_bytes,
        iv=LOCAL_SDK_SSL_IV,
    ) == STREAM_SETUP_BODY
    assert command_sock.closed is True
    assert stream_sock.closed is True


def test_ezviz_local_sdk_client_builds_stream_setup_from_preview_session() -> None:
    command_response = build_ezviz_local_sdk_frame(
        command=0x2012,
        body="<Response><Result>0</Result><Session>765</Session></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    stream_response = build_ezviz_local_sdk_frame(
        command=0x3106,
        body="<Response><Result>0</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    command_sock = _FakeSocket([command_response])
    stream_sock = _FakeSocket([stream_response])

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        return command_sock if address[1] == 9010 else stream_sock

    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=socket_factory,
        iv_factory=lambda _size: LOCAL_SDK_SSL_IV,
    ) as client:
        result = client.bootstrap_preview_from_fields(
            preview_request=EzvizLocalPreviewRequest(
                operation_code="0123456",
                channel=1,
                receiver_info="receiver",
                receiver_info_ex="receiver-ex",
            ),
            preview_sequence=31,
            stream_setup_sequence=32,
            stream_rate=2,
            stream_mode=1,
        )

    assert result.pre_start is None
    assert result.preview.response.header.command == 0x2012
    assert result.stream_setup.response.header.command == 0x3106
    stream_request = parse_ezviz_local_sdk_frame(stream_sock.sent[0])
    assert stream_request.header.sequence == 32
    assert decrypt_ezviz_local_sdk_body_aes_cbc(
        stream_request.body,
        key=device_info.key_bytes,
        iv=LOCAL_SDK_SSL_IV,
    ) == build_ezviz_local_stream_setup_request_body(
        session="765",
        rate=2,
        mode=1,
    )


def test_ezviz_local_sdk_client_can_bind_command_source_port() -> None:
    command_response = build_ezviz_local_sdk_frame(
        command=0x2012,
        body="<Response><Result>257</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    command_sock = _FakeSocket([command_response])
    connect_calls: list[tuple[tuple[str, int], float | None, tuple[str, int] | None]] = []

    def socket_factory(
        address: tuple[str, int],
        timeout: float | None,
        source_address: tuple[str, int] | None = None,
    ) -> _FakeSocket:
        connect_calls.append((address, timeout, source_address))
        return command_sock

    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=socket_factory,
        iv_factory=lambda _size: LOCAL_SDK_SSL_IV,
        command_source_port=10103,
    ) as client, pytest.raises(PyEzvizError, match="Result=257"):
        client.bootstrap_preview_from_fields(
            preview_request=EzvizLocalPreviewRequest(
                operation_code="0123456",
                channel=1,
                receiver_info="receiver",
                receiver_info_ex="receiver-ex",
            )
        )

    assert connect_calls == [(("192.0.2.10", 9010), 5.0, ("", 10103))]


@pytest.mark.parametrize("source_port", [0, 65536])
def test_ezviz_local_sdk_client_rejects_non_advertisable_source_port(
    source_port: int,
) -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with pytest.raises(PyEzvizError, match="between 1 and 65535"):
        EzvizLocalSdkClient(
            endpoint,
            device_info,
            command_source_port=source_port,
        )


def test_local_sdk_source_port_can_reopen_immediately() -> None:
    timeout = 1.0
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen()

    reservation = socket.socket()
    reservation.bind(("127.0.0.1", 0))
    source_address = ("127.0.0.1", reservation.getsockname()[1])
    reservation.close()

    try:
        first = _connect_with_optional_source_address(
            socket.create_connection,
            server.getsockname(),
            timeout,
            source_address=source_address,
        )
        first_peer, _ = server.accept()
        first.close()
        while first_peer.recv(1024):
            pass
        first_peer.close()

        second = _connect_with_optional_source_address(
            socket.create_connection,
            server.getsockname(),
            timeout,
            source_address=source_address,
        )
        second_peer, _ = server.accept()
        assert second.getsockname()[1] == source_address[1]
        second.close()
        second_peer.close()
    finally:
        server.close()


def test_local_sdk_source_port_uses_exclusive_binding_on_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exclusive_option = 0x100

    class ConnectSocket:
        def __init__(self) -> None:
            self.option_calls: list[tuple[int, int, int]] = []
            self.bound_address: tuple[str, int] | None = None

        def settimeout(self, _timeout: float | None) -> None:
            return

        def setsockopt(self, level: int, option: int, value: int) -> None:
            self.option_calls.append((level, option, value))

        def bind(self, address: tuple[str, int]) -> None:
            self.bound_address = address

        def connect(self, _target: tuple[str, int]) -> None:
            return

        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", 10103)

        def close(self) -> None:
            return

    exclusive_socket = ConnectSocket()
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._WINDOWS_EXCLUSIVE_SOURCE_BIND",
        True,
    )
    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", exclusive_option, raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010))
        ],
    )
    monkeypatch.setattr(socket, "socket", lambda *_args: exclusive_socket)

    result = _create_reusable_source_connection(
        ("192.0.2.10", 9010),
        1.0,
        source_address=("", 10103),
    )

    assert result is exclusive_socket
    assert exclusive_socket.option_calls == [
        (socket.SOL_SOCKET, exclusive_option, 1)
    ]
    assert exclusive_socket.bound_address == ("", 10103)


def test_windows_wildcard_source_retries_exclusive_bind_on_route_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connected_socket = object()
    calls: list[tuple[tuple[Any, ...], bool]] = []

    def connect_bound_source_socket(
        _family: int,
        _sock_type: int,
        _protocol: int,
        _target: Any,
        _timeout: float | None,
        *,
        source_address: tuple[Any, ...],
        exclusive: bool,
    ) -> Any:
        calls.append((source_address, exclusive))
        if source_address == ("", 10103):
            raise OSError(errno.EADDRINUSE, "owned on another interface")
        return connected_socket

    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._WINDOWS_EXCLUSIVE_SOURCE_BIND",
        True,
    )
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._connect_bound_source_socket",
        connect_bound_source_socket,
    )
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._windows_concrete_source_address",
        lambda _address, _family, _target: ("192.0.2.25", 10103),
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010))
        ],
    )

    assert _create_reusable_source_connection(
        ("192.0.2.10", 9010),
        1.0,
        source_address=("", 10103),
    ) is connected_socket
    assert calls == [
        (("", 10103), True),
        (("192.0.2.25", 10103), True),
    ]


def test_source_connection_recomputes_timeout_between_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connected_socket = object()
    timeouts: list[float | None] = []

    def connect_bound_source_socket(
        _family: int,
        _sock_type: int,
        _protocol: int,
        _target: Any,
        timeout: float | None,
        *,
        source_address: tuple[Any, ...],
        exclusive: bool,
    ) -> Any:
        del source_address, exclusive
        timeouts.append(timeout)
        if len(timeouts) == 1:
            raise OSError(errno.ETIMEDOUT, "first address timed out")
        return connected_socket

    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._WINDOWS_EXCLUSIVE_SOURCE_BIND",
        False,
    )
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._connect_bound_source_socket",
        connect_bound_source_socket,
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.11", 9010)),
        ],
    )
    clock = iter((0.0, 0.0, 0.5)).__next__

    assert _create_reusable_source_connection(
        ("camera.example", 9010),
        1.0,
        source_address=("", 10103),
        deadline=1.1,
        monotonic=clock,
    ) is connected_socket
    assert timeouts == pytest.approx([1.0, 0.6])


def test_source_connection_final_timeout_uses_deadline_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    timeouts: list[float | None] = []

    def connect_bound_source_socket(
        _family: int,
        _sock_type: int,
        _protocol: int,
        _target: Any,
        timeout: float | None,
        *,
        source_address: tuple[Any, ...],
        exclusive: bool,
    ) -> Any:
        del source_address, exclusive
        timeouts.append(timeout)
        raise TimeoutError

    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._WINDOWS_EXCLUSIVE_SOURCE_BIND",
        False,
    )
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api._connect_bound_source_socket",
        connect_bound_source_socket,
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.11", 9010)),
        ],
    )
    clock = iter((0.0, 0.5, 1.5)).__next__

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="connect"):
        _create_reusable_source_connection(
            ("camera.example", 9010),
            1.0,
            source_address=("", 10103),
            deadline=2.0,
            monotonic=clock,
        )

    assert timeouts == [1.0, 0.5]


def test_hostname_resolution_obeys_absolute_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = Event()
    max_elapsed = 0.5

    def getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        release.wait(timeout=1.0)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    started_at = time.monotonic()
    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="resolution"):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=started_at + 0.02,
        )
    elapsed = time.monotonic() - started_at
    release.set()

    assert elapsed < max_elapsed


def test_hostname_resolution_uses_bounded_shared_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    max_elapsed = 0.1
    resolution_started = Event()
    second_resolution_started = Event()
    release = Event()
    calls = 0

    def getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        nonlocal calls
        calls += 1
        resolution_started.set()
        if calls == 2:
            second_resolution_started.set()
        release.wait(timeout=1.0)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=time.monotonic() + 0.02,
        )
    assert resolution_started.wait(timeout=1.0)

    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=time.monotonic() + 0.02,
        )
    started_at = time.monotonic()
    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="resolver is still busy"):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=time.monotonic() + 0.5,
        )
    elapsed = time.monotonic() - started_at

    assert calls == 1
    assert elapsed < max_elapsed
    release.set()
    assert not second_resolution_started.wait(timeout=0.05)


def test_deadline_expiry_between_addresses_does_not_allocate_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []

    class ConnectSocket:
        closed = False

        def settimeout(self, _timeout: float | None) -> None:
            return

        def connect(self, _target: Any) -> None:
            raise OSError(errno.ETIMEDOUT, "first address timed out")

        def close(self) -> None:
            self.closed = True

    def socket_factory(*_args: object) -> ConnectSocket:
        sock = ConnectSocket()
        created.append(sock)
        return sock

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.11", 9010)),
        ],
    )
    monkeypatch.setattr(socket, "socket", socket_factory)
    clock = iter((0.0, 0.5, 1.1)).__next__

    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=1.0,
            monotonic=clock,
        )

    assert len(created) == 1
    assert created[0].closed is True


def test_final_address_timeout_uses_deadline_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    timeouts: list[float | None] = []

    class ConnectSocket:
        def settimeout(self, timeout: float | None) -> None:
            timeouts.append(timeout)

        def connect(self, _target: Any) -> None:
            raise TimeoutError

        def close(self) -> None:
            return

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.11", 9010)),
        ],
    )
    monkeypatch.setattr(socket, "socket", lambda *_args: ConnectSocket())
    clock = iter((0.0, 0.5, 1.5)).__next__

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="connect"):
        _connect_with_optional_source_address(
            socket.create_connection,
            ("camera.example", 9010),
            1.0,
            deadline=2.0,
            monotonic=clock,
        )

    assert timeouts == [1.0, 0.5]


def test_windows_ipv6_wildcard_source_preserves_route_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class RouteSocket:
        def connect(self, _target: Any) -> None:
            return

        def getsockname(self) -> tuple[str, int, int, int]:
            return ("fe80::25", 53000, 0, 7)

        def close(self) -> None:
            return

    monkeypatch.setattr(socket, "socket", lambda *_args: RouteSocket())

    assert _windows_concrete_source_address(
        ("::", 10103),
        socket.AF_INET6,
        ("fe80::10", 9010, 0, 7),
    ) == ("fe80::25", 10103, 0, 7)


def test_local_sdk_source_port_maps_established_connection_conflict() -> None:
    class ConnectSocket:
        def settimeout(self, _timeout: float | None) -> None:
            return

        def setsockopt(self, _level: int, _option: int, _value: int) -> None:
            return

        def bind(self, _address: tuple[str, int]) -> None:
            return

        def connect(self, _target: tuple[str, int]) -> None:
            raise OSError(errno.EADDRNOTAVAIL, "duplicate TCP tuple")

        def close(self) -> None:
            return


    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_args, **_kwargs: [
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 9010))
            ],
        )
        monkeypatch.setattr(socket, "socket", lambda *_args: ConnectSocket())

        with pytest.raises(PyEzvizError, match="receiver port 10103 is already in use"):
            _connect_with_optional_source_address(
                socket.create_connection,
                ("192.0.2.10", 9010),
                1.0,
                source_address=("127.0.0.1", 10103),
            )


def test_local_sdk_source_host_preserves_bind_address_error() -> None:
    bind_error = OSError(errno.EADDRNOTAVAIL, "source address is not configured")

    def socket_factory(
        _address: tuple[str, int],
        _timeout: float | None,
        _source_address: tuple[str, int] | None = None,
    ) -> Any:
        raise bind_error

    with pytest.raises(OSError) as error:
        _connect_with_optional_source_address(
            socket_factory,
            ("192.0.2.10", 9010),
            1.0,
            source_address=("192.0.2.99", 10103),
        )

    assert error.value is bind_error


def test_local_sdk_source_port_reports_an_active_conflict() -> None:
    timeout = 1.0
    target = socket.socket()
    target.bind(("127.0.0.1", 0))
    target.listen()
    occupied = socket.socket()
    occupied.bind(("127.0.0.1", 0))
    occupied.listen()
    source_address = occupied.getsockname()

    try:
        with pytest.raises(
            PyEzvizError,
            match=rf"receiver port {source_address[1]} is already in use",
        ):
            _connect_with_optional_source_address(
                socket.create_connection,
                target.getsockname(),
                timeout,
                source_address=source_address,
            )
    finally:
        occupied.close()
        target.close()


def test_ezviz_local_sdk_client_missing_session_reports_result() -> None:
    command_response = build_ezviz_local_sdk_frame(
        command=0x2012,
        body="<Response><Result>257</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    command_sock = _FakeSocket([command_response])

    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=lambda _address, _timeout: command_sock,
        iv_factory=lambda _size: LOCAL_SDK_SSL_IV,
    ) as client, pytest.raises(
        PyEzvizError, match=r"missing Session \(Result=257\)"
    ):
        client.bootstrap_preview_from_fields(
            preview_request=EzvizLocalPreviewRequest(
                operation_code="0123456",
                channel=1,
                receiver_info="receiver",
                receiver_info_ex="receiver-ex",
            ),
        )


def test_ezviz_local_sdk_client_temporarily_bounds_stream_read_timeout(
    monkeypatch,
) -> None:
    stream_byte = b"x"
    stream_sock = _FakeSocket([stream_byte])
    stream_sock.timeout = 3.0
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api.read_ezviz_interleaved_rtp_frame_after_prefix",
        lambda sock, *, max_prefix_bytes: sock.recv(1),
    )
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=lambda _address, _timeout: stream_sock,
    ) as client:
        ticks = iter([0.0, 0.0])
        result = client.read_stream_frame_after_prefix(
            timeout=0.75,
            monotonic=lambda: next(ticks),
        )

    assert result == stream_byte
    assert stream_sock.timeout_history == [5.0, 0.75, 5.0]


def test_ezviz_local_sdk_client_preserves_configured_stream_timeout(monkeypatch) -> None:
    stream_byte = b"x"
    stream_sock = _FakeSocket([stream_byte])
    stream_sock.timeout = 3.0
    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api.read_ezviz_interleaved_rtp_frame_after_prefix",
        lambda sock, *, max_prefix_bytes: sock.recv(1),
    )
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=lambda _address, _timeout: stream_sock,
    ) as client:
        ticks = iter([0.0, 0.0])
        result = client.read_stream_frame_after_prefix(
            timeout=60.0,
            monotonic=lambda: next(ticks),
        )

    assert result == stream_byte
    assert stream_sock.timeout_history == [5.0, 5.0, 5.0]


def test_ezviz_local_sdk_client_enforces_total_stream_read_deadline(
    monkeypatch,
) -> None:
    stream_sock = _FakeSocket([b"x", b"y"])
    stream_sock.timeout = 5.0

    def read_fragmented(sock, *, max_prefix_bytes):
        sock.recv(1)
        sock.recv(1)
        return sock.recv(1)

    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api.read_ezviz_interleaved_rtp_frame_after_prefix",
        read_fragmented,
    )
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )
    ticks = iter([0.0, 0.1, 0.6, 1.1])

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=lambda _address, _timeout: stream_sock,
    ) as client, pytest.raises(EzvizLocalSdkDeadlineExpired):
        client.read_stream_frame_after_prefix(
            timeout=1.0,
            monotonic=lambda: next(ticks),
        )

    assert stream_sock.timeout_history == [5.0, 0.9, 5.0, 0.4, 5.0]


def test_ezviz_local_sdk_command_response_uses_absolute_capture_deadline(
    monkeypatch,
) -> None:
    command_sock = _FakeSocket([])
    command_sock.timeout = 5.0
    connect_timeouts: list[float | None] = []

    def read_fragmented(sock, *, trailer_length):
        del trailer_length
        sock.recv(1)
        return sock.recv(1)

    monkeypatch.setattr(
        "pyezvizapi.streaming.local.hcnetsdk.api.read_ezviz_local_sdk_frame",
        read_fragmented,
    )
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    device_info = EzvizCasDeviceInfo(
        serial="CAM123456",
        operation_code="0123456",
        key="1234567890abcdef",
    )
    ticks = iter([0.0, 0.25, 1.1])

    def socket_factory(_address, timeout):
        connect_timeouts.append(timeout)
        return command_sock

    with EzvizLocalSdkClient(
        endpoint,
        device_info,
        socket_factory=socket_factory,
    ) as client, pytest.raises(EzvizLocalSdkDeadlineExpired):
        client.send_encrypted_command(
            EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
            b"<Request/>",
            deadline=1.0,
            monotonic=lambda: next(ticks),
        )

    assert connect_timeouts == [1.0]
    assert command_sock.timeout_history == [5.0, 0.75, 5.0]


@pytest.mark.parametrize("read_kind", ("command_response", "stream_media"))
def test_local_deadline_read_invalidates_socket(read_kind: str) -> None:
    response = build_ezviz_local_sdk_frame(
        command=EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
        body=b"<Response><Result>0</Result></Response>",
    ) + LOCAL_SDK_RESPONSE_TRAILER
    media_payload = b"media"
    media = b"\x24\x00" + len(media_payload).to_bytes(2, "big") + media_payload
    first_data = response[:1] if read_kind == "command_response" else media[:2]
    replacement_data = response if read_kind == "command_response" else media
    interrupted_sock = _FakeSocket([first_data])
    replacement_sock = _FakeSocket([replacement_data])
    sockets = iter([interrupted_sock, replacement_sock])
    client = EzvizLocalSdkClient(
        HcNetSdkLanEndpoint(
            serial="CAM123456",
            host="192.0.2.10",
            command_port=9010,
            stream_port=9020,
        ),
        EzvizCasDeviceInfo(
            serial="CAM123456",
            operation_code="0123456",
            key="1234567890abcdef",
        ),
        timeout=10.0,
        socket_factory=lambda _address, _timeout: next(sockets),
    )
    ticks = iter([0.0, 0.1, 0.2, 1.1])

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="read"):
        if read_kind == "command_response":
            client.send_encrypted_command(
                EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
                b"<Request/>",
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )
        else:
            client.read_stream_frame_after_prefix(
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )

    assert interrupted_sock.closed is True
    if read_kind == "command_response":
        exchange = client.send_encrypted_command(
            EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
            b"<Request/>",
        )
        assert exchange.response.header.command == EZVIZ_LOCAL_SDK_PREVIEW_COMMAND
    else:
        frame = client.read_stream_frame_after_prefix()
        assert frame.frame.payload == media_payload


@pytest.mark.parametrize("read_kind", ("tcp", "media"))
def test_command_port_deadline_read_invalidates_socket(read_kind: str) -> None:
    tcp_payload = b"ok"
    tcp_frame = build_hcnetsdk_tcp_frame(tcp_payload)
    media_payload = b"media"
    media_frame = (
        b"\x24\x00"
        + (len(media_payload) + 4).to_bytes(2, "little")
        + media_payload
    )
    expected_frame = tcp_frame if read_kind == "tcp" else media_frame
    interrupted_sock = _FakeSocket(
        [expected_frame[:1] if read_kind == "tcp" else expected_frame[:2]]
    )
    replacement_sock = _FakeSocket([expected_frame])
    sockets = iter([interrupted_sock, replacement_sock])
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123456", host="192.0.2.10"),
        timeout=10.0,
        socket_factory=lambda _address, _timeout: next(sockets),
    )
    ticks = iter([0.0, 0.2, 1.1])

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="read"):
        if read_kind == "tcp":
            client.read_tcp_frame(
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )
        else:
            client.read_media_frame_after_prefix(
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )

    assert interrupted_sock.closed is True
    if read_kind == "tcp":
        assert client.read_tcp_frame().body == tcp_payload
    else:
        assert client.read_media_frame_after_prefix().frame.payload == media_payload


def test_command_port_expected_media_timeout_preserves_socket() -> None:
    class QuietSocket(_FakeSocket):
        def recv(self, _length: int) -> bytes:
            raise TimeoutError

    sock = QuietSocket([])
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123456", host="192.0.2.10"),
        timeout=10.0,
        socket_factory=lambda _address, _timeout: sock,
    )
    ticks = iter([0.0, 0.1])

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="read"):
        client.read_media_frame_after_prefix(
            deadline=1.0,
            monotonic=lambda: next(ticks),
            invalidate_on_deadline=False,
        )

    assert sock.closed is False
    assert client.connected is True
    client.send_command_frame(b"keepalive")
    assert sock.sent == [b"keepalive"]


def test_deadline_aware_command_port_login_requires_pre_generated_key() -> None:
    def unexpected_socket_factory(
        _address: tuple[str, int],
        _timeout: float | None,
    ) -> Any:
        pytest.fail("invalid deadline login must fail before connecting")

    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123456", host="192.0.2.10"),
        socket_factory=unexpected_socket_factory,
    )

    with pytest.raises(PyEzvizError, match="pre-generated rsa_key"):
        client.login(
            password=b"123456",
            local_ip="192.0.2.20",
            deadline=1.0,
            monotonic=lambda: 0.0,
        )


def test_command_port_partial_expected_media_timeout_invalidates_socket() -> None:
    media_payload = b"media"
    media_frame = (
        b"\x24\x00"
        + (len(media_payload) + 4).to_bytes(2, "little")
        + media_payload
    )
    interrupted_sock = _FakeSocket([media_frame[:2]])
    replacement_sock = _FakeSocket([media_frame])
    sockets = iter([interrupted_sock, replacement_sock])
    client = HcNetSdkCommandPortClient(
        HcNetSdkLanEndpoint(serial="CAM123456", host="192.0.2.10"),
        timeout=10.0,
        socket_factory=lambda _address, _timeout: next(sockets),
    )
    ticks = iter([0.0, 0.1, 1.1])

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="read"):
        client.read_media_frame_after_prefix(
            deadline=1.0,
            monotonic=lambda: next(ticks),
            invalidate_on_deadline=False,
        )

    assert interrupted_sock.closed is True
    assert client.connected is False
    assert client.read_media_frame_after_prefix().frame.payload == media_payload


@pytest.mark.parametrize("client_kind", ("local", "command_port"))
def test_local_command_writes_use_remaining_capture_deadline(client_kind: str) -> None:
    configured_timeout = 10.0
    remaining_timeout = 0.75

    class BlockingSendSocket(_FakeSocket):
        def sendall(self, data: bytes) -> None:
            del data
            raise TimeoutError

    command_sock = BlockingSendSocket([])
    command_sock.timeout = configured_timeout
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    ticks = iter([0.0, 0.25])

    def clock() -> float:
        return next(ticks)

    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        if client_kind == "local":
            device_info = EzvizCasDeviceInfo(
                serial="CAM123456",
                operation_code="0123456",
                key="1234567890abcdef",
            )
            with EzvizLocalSdkClient(
                endpoint,
                device_info,
                timeout=configured_timeout,
                socket_factory=lambda _address, _timeout: command_sock,
            ) as local_client:
                local_client.send_encrypted_command(
                    EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
                    b"<Request/>",
                    deadline=1.0,
                    monotonic=clock,
                )
        else:
            with HcNetSdkCommandPortClient(
                endpoint,
                timeout=configured_timeout,
                socket_factory=lambda _address, _timeout: command_sock,
            ) as command_client:
                command_client.send_command_frame(
                    b"request",
                    deadline=1.0,
                    monotonic=clock,
                )

    assert remaining_timeout in command_sock.timeout_history
    assert command_sock.timeout_history[-1] == configured_timeout


@pytest.mark.parametrize("client_kind", ("local", "command_port"))
def test_partial_deadline_write_invalidates_local_socket(client_kind: str) -> None:
    class PartialWriteSocket(_FakeSocket):
        def sendall(self, data: bytes) -> None:
            self.sent.append(data[:1])
            raise TimeoutError

    command_sock = PartialWriteSocket([])
    command_sock.timeout = 10.0
    replacement_sock = _FakeSocket(
        [
            build_ezviz_local_sdk_frame(
                command=EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
                body=b"<Response><Result>0</Result></Response>",
            )
            + LOCAL_SDK_RESPONSE_TRAILER
        ]
    )
    sockets = iter([command_sock, replacement_sock])
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )
    ticks = iter([0.0, 0.25])
    client: EzvizLocalSdkClient | HcNetSdkCommandPortClient

    with pytest.raises(EzvizLocalSdkDeadlineExpired, match="write"):
        if client_kind == "local":
            client = EzvizLocalSdkClient(
                endpoint,
                EzvizCasDeviceInfo(
                    serial="CAM123456",
                    operation_code="0123456",
                    key="1234567890abcdef",
                ),
                timeout=10.0,
                socket_factory=lambda _address, _timeout: next(sockets),
            )
            client.send_encrypted_command(
                EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
                b"<Request/>",
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )
        else:
            client = HcNetSdkCommandPortClient(
                endpoint,
                timeout=10.0,
                socket_factory=lambda _address, _timeout: next(sockets),
            )
            client.send_command_frame(
                b"request",
                deadline=1.0,
                monotonic=lambda: next(ticks),
            )

    assert command_sock.sent
    assert command_sock.closed is True
    if isinstance(client, EzvizLocalSdkClient):
        exchange = client.send_encrypted_command(
            EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
            b"<Request/>",
        )
        assert exchange.response.header.command == EZVIZ_LOCAL_SDK_PREVIEW_COMMAND
    else:
        assert client.connect() is replacement_sock


@pytest.mark.parametrize("client_kind", ("local", "command_port"))
def test_local_connect_timeout_uses_capture_deadline_exception(client_kind: str) -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123456",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )

    def socket_factory(_address: tuple[str, int], _timeout: float | None) -> Any:
        raise TimeoutError

    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        if client_kind == "local":
            device_info = EzvizCasDeviceInfo(
                serial="CAM123456",
                operation_code="0123456",
                key="1234567890abcdef",
            )
            local_client = EzvizLocalSdkClient(
                endpoint,
                device_info,
                timeout=10.0,
                socket_factory=socket_factory,
            )
            local_client.send_encrypted_command(
                EZVIZ_LOCAL_SDK_PREVIEW_COMMAND,
                b"<Request/>",
                deadline=1.0,
                monotonic=lambda: 0.0,
            )
        else:
            command_client = HcNetSdkCommandPortClient(
                endpoint,
                timeout=10.0,
                socket_factory=socket_factory,
            )
            command_client.send_command_frame(
                b"request",
                deadline=1.0,
                monotonic=lambda: 0.0,
            )


def test_apk_observed_command_ids_are_named() -> None:
    assert HcNetSdkDvrCommand.GET_WIFI_CFG == 307
    assert HcNetSdkDvrCommand.SET_WIFI_CFG == 306
    assert HcNetSdkDvrCommand.GET_HD_CFG == 1054
    assert HcNetSdkDvrCommand.GET_CAMERA_PARAM_CFG == 1067
    assert HcNetSdkDvrCommand.GET_COMPRESSION_CFG_V30 == 1040


def test_ezviz_lan_login_candidates_match_apk_order() -> None:
    candidates = ezviz_lan_login_candidates(" ABCDEF ", command_port=9010)

    assert candidates[0].api == "NET_DVR_Login_V40"
    assert candidates[0].username == HCNETSDK_EZVIZ_DEFAULT_USERNAME
    assert candidates[0].password == "ABCDEF"
    assert candidates[0].port == HCNETSDK_DEFAULT_TLS_PORT
    assert candidates[0].https is True

    assert candidates[1].api == "NET_DVR_Login_V30"
    assert candidates[1].username == HCNETSDK_EZVIZ_DEFAULT_USERNAME
    assert candidates[1].password == "ABCDEF"
    assert candidates[1].port == 9010

    assert candidates[2].api == "NET_DVR_Login_V30"
    assert candidates[2].username == HCNETSDK_EZVIZ_LOCAL_USERNAME
    assert candidates[2].password == "22a5028b9808c7bf"
    assert candidates[2].port == 9010


def test_ezviz_lan_settings_login_candidates_can_match_scanned_tls_only_path() -> None:
    candidates = ezviz_lan_settings_login_candidates(
        "ABCDEF",
        command_port=9010,
        login_with_8443=True,
    )

    assert [(candidate.api, candidate.port) for candidate in candidates] == [
        ("NET_DVR_Login_V40", HCNETSDK_DEFAULT_TLS_PORT),
    ]


def test_ezviz_lan_settings_login_candidates_can_skip_tls_for_compatibility() -> None:
    candidates = ezviz_lan_settings_login_candidates(
        "ABCDEF",
        command_port=9010,
        login_with_8443=False,
    )

    assert [(candidate.username, candidate.api, candidate.port) for candidate in candidates] == [
        (HCNETSDK_EZVIZ_DEFAULT_USERNAME, "NET_DVR_Login_V40", 9010),
        (HCNETSDK_EZVIZ_LOCAL_USERNAME, "NET_DVR_Login_V40", 9010),
    ]
    assert [candidate.https for candidate in candidates] == [False, False]


def test_ezviz_lan_settings_login_candidates_try_v40_command_fallback() -> None:
    candidates = ezviz_lan_settings_login_candidates(
        "ABCDEF",
        command_port=9010,
        login_with_8443=None,
    )

    assert [(candidate.api, candidate.port, candidate.https) for candidate in candidates] == [
        ("NET_DVR_Login_V40", HCNETSDK_DEFAULT_TLS_PORT, True),
        ("NET_DVR_Login_V40", 9010, False),
        ("NET_DVR_Login_V40", 9010, False),
    ]


@pytest.mark.parametrize(
    ("login_with_8443", "login_port", "open_8000", "updates"),
    (
        (True, HCNETSDK_DEFAULT_TLS_PORT, True, True),
        (None, HCNETSDK_DEFAULT_TLS_PORT, False, True),
        (False, HCNETSDK_DEFAULT_TLS_PORT, True, False),
        (None, 9010, True, False),
        (True, HCNETSDK_DEFAULT_TLS_PORT, None, False),
    ),
)
def test_ezviz_lan_settings_updates_services_switch_matches_presenter(
    login_with_8443: bool | None,
    login_port: int,
    open_8000: bool | None,
    updates: bool,
) -> None:
    assert (
        ezviz_lan_settings_updates_services_switch(
            login_with_8443=login_with_8443,
            login_port=login_port,
            open_8000=open_8000,
        )
        is updates
    )


def test_ezviz_lan_local_user_password_matches_add_md5_util() -> None:
    assert ezviz_lan_local_user_password("ABCDEF") == "22a5028b9808c7bf"


def test_ezviz_lan_password_store_names_match_dev_pwd_util() -> None:
    assert (
        ezviz_lan_password_store_name(" user123 ")
        == f"user123{HCNETSDK_EZVIZ_LAN_PASSWORD_PREF_SUFFIX}"
    )
    assert (
        ezviz_lan_password_store_key(" CAM123456 ")
        == f"{HCNETSDK_EZVIZ_LAN_PASSWORD_KEY_PREFIX}CAM123456"
    )


@pytest.mark.parametrize(
    ("func", "value"),
    (
        (ezviz_lan_password_store_name, " "),
        (ezviz_lan_password_store_key, ""),
    ),
)
def test_ezviz_lan_password_store_rejects_empty_values(
    func: Callable[[str], str], value: str
) -> None:
    with pytest.raises(PyEzvizError):
        func(value)


def test_hcnetsdk_stdxml_config_request_matches_jna_shape() -> None:
    request = hcnetsdk_stdxml_config_request(HCNETSDK_EZVIZ_SERVICES_SWITCH_GET)
    hint = request.to_native_args_hint()

    assert request.request_bytes == HCNETSDK_EZVIZ_SERVICES_SWITCH_GET.encode()
    assert request.in_buffer_bytes == STDXML_EMPTY_BUFFER
    assert request.android_helper_compatible is True
    assert hint["api"] == "NET_DVR_STDXMLConfig"
    assert hint["input"]["field_order"] == HCNETSDK_STDXML_INPUT_FIELD_ORDER
    assert hint["input"]["dwRequestUrlLen"] == len(request.request_bytes)
    assert hint["input"]["lpRequestUrl"] == "<request-url-buffer>"
    assert hint["input"]["lpInBuffer"] is None
    assert hint["input"]["dwInBufferSize"] == 0
    assert hint["input"]["dwRecvTimeOut"] == 0
    assert hint["input"]["byForceEncrpt"] == 0
    assert hint["input"]["byNumOfMultiPart"] == 0
    assert hint["input"]["byResLength"] == 30
    assert hint["output"]["field_order"] == HCNETSDK_STDXML_OUTPUT_FIELD_ORDER
    assert hint["output"]["dwOutBufferSize"] == HCNETSDK_STDXML_DEFAULT_OUTPUT_BUFFER_SIZE
    assert hint["output"]["dwStatusSize"] == HCNETSDK_STDXML_DEFAULT_STATUS_BUFFER_SIZE
    assert hint["output"]["byResLength"] == 32
    assert HCNETSDK_STDXML_ANDROID_REQUEST_BUFFER_SIZE == 1024


def test_hcnetsdk_stdxml_config_request_can_include_bridge_buffers() -> None:
    request = hcnetsdk_stdxml_config_request(
        STDXML_TEST_REQUEST,
        in_buffer=STDXML_TEST_INPUT_BUFFER,
        recv_timeout=30,
        force_encrypt=1,
        num_of_multi_part=2,
    )

    hint = request.to_native_args_hint(include_buffers=True)

    assert request.android_helper_compatible is False
    assert hint["input"]["lpRequestUrl"] == STDXML_TEST_REQUEST
    assert hint["input"]["lpInBuffer"] == STDXML_TEST_INPUT_BUFFER
    assert hint["input"]["dwInBufferSize"] == 4
    assert hint["input"]["dwRecvTimeOut"] == 30
    assert hint["input"]["byForceEncrpt"] == 1
    assert hint["input"]["byNumOfMultiPart"] == 2


def test_hcnetsdk_stdxml_isapi_request_rejects_invalid_method_or_path() -> None:
    with pytest.raises(PyEzvizError, match="method"):
        hcnetsdk_stdxml_isapi_request("PUT x", "/ISAPI/Test")
    with pytest.raises(PyEzvizError, match="path"):
        hcnetsdk_stdxml_isapi_request("PUT", "ISAPI/Test")


def test_hcnetsdk_stdxml_response_json_accepts_mapping_text_and_bytes() -> None:
    assert hcnetsdk_stdxml_response_json({"statusCode": 1}) == {"statusCode": 1}
    assert hcnetsdk_stdxml_response_json('{"statusCode":1}') == {"statusCode": 1}
    assert hcnetsdk_stdxml_response_json(b'{"statusCode":1}') == {"statusCode": 1}
    assert hcnetsdk_stdxml_response_json(b'{"statusCode":1}\x00\x00') == {
        "statusCode": 1
    }
    assert hcnetsdk_stdxml_response_json('{"statusCode":1}\x00\x00') == {
        "statusCode": 1
    }


def test_hcnetsdk_stdxml_response_json_rejects_invalid_payload() -> None:
    with pytest.raises(PyEzvizError, match="JSON"):
        hcnetsdk_stdxml_response_json("not-json")
    with pytest.raises(PyEzvizError, match="object"):
        hcnetsdk_stdxml_response_json("[1]")


def test_hcnetsdk_runtime_code_does_not_import_or_load_native_libraries() -> None:
    source = Path("pyezvizapi/streaming/local/hcnetsdk/api.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden_imports: set[str] = set()
    forbidden_calls: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            forbidden_imports.update(
                alias.name for alias in node.names if alias.name in {"ctypes", "cffi"}
            )
        elif isinstance(node, ast.ImportFrom) and node.module in {"ctypes", "cffi"}:
            forbidden_imports.add(node.module)
        elif isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Attribute) and function.attr in {
                "CDLL",
                "LoadLibrary",
                "WinDLL",
            }:
                forbidden_calls.add(function.attr)
            elif isinstance(function, ast.Name) and function.id in {
                "CDLL",
                "LoadLibrary",
                "WinDLL",
            }:
                forbidden_calls.add(function.id)

    assert forbidden_imports == set()
    assert forbidden_calls == set()


def test_ezviz_lan_services_switch_payload_matches_settings_checkbox() -> None:
    payload = ezviz_lan_services_switch_payload(
        {"servicesSwitch": {"hiksdk": 0, "web": 0, "rtsp": 1}, "other": 2},
        enabled=True,
    )

    assert ezviz_lan_services_switch_get_request() == HCNETSDK_EZVIZ_SERVICES_SWITCH_GET
    assert ezviz_lan_services_switch_get_config().request == (
        HCNETSDK_EZVIZ_SERVICES_SWITCH_GET
    )
    assert HCNETSDK_EZVIZ_SERVICES_SWITCH_GET == (
        "GET /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n"
    )
    assert payload == {
        "servicesSwitch": {"hiksdk": 1, "web": 1, "rtsp": 1},
        "other": 2,
    }


def test_ezviz_lan_services_switch_payload_can_disable_missing_block() -> None:
    assert ezviz_lan_services_switch_payload(None, enabled=False) == {
        "servicesSwitch": {"hiksdk": 0, "web": 0},
    }


def test_ezviz_lan_services_switch_put_request_matches_hcnetutil() -> None:
    payload = {"servicesSwitch": {"hiksdk": 1, "web": 1}, "other": 2}

    assert HCNETSDK_EZVIZ_SERVICES_SWITCH_PUT == (
        "PUT /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n"
    )
    assert ezviz_lan_services_switch_put_request(payload) == (
        HCNETSDK_EZVIZ_SERVICES_SWITCH_PUT
        + '{"servicesSwitch":{"hiksdk":1,"web":1},"other":2}'
        + "\r\n"
    )
    assert ezviz_lan_services_switch_put_config(payload).request == (
        ezviz_lan_services_switch_put_request(payload)
    )
    assert ezviz_lan_services_switch_update_config(
        {"servicesSwitch": {"hiksdk": 0, "web": 0}},
        enabled=True,
    ).request == ezviz_lan_services_switch_put_request(
        {"servicesSwitch": {"hiksdk": 1, "web": 1}}
    )


def test_ezviz_lan_services_switch_set_payload_updates_named_switches() -> None:
    payload = ezviz_lan_services_switch_set_payload(
        {"servicesSwitch": {"rtsp": 1, "upnp": 1, "web": 0, "hiksdk": 1}},
        web=True,
    )

    assert payload == {"servicesSwitch": {"rtsp": 1, "upnp": 1, "web": 1, "hiksdk": 1}}
    assert ezviz_lan_services_switch_set_config(
        {"servicesSwitch": {"rtsp": 1, "upnp": 1, "web": 0, "hiksdk": 1}},
        web=True,
    ).request == ezviz_lan_services_switch_put_request(payload)


def test_ezviz_lan_services_switch_set_payload_can_set_all_switches() -> None:
    assert ezviz_lan_services_switch_set_payload(
        None,
        hiksdk=True,
        web=True,
        rtsp=False,
        upnp=1,
    ) == {"servicesSwitch": {"hiksdk": 1, "web": 1, "rtsp": 0, "upnp": 1}}


def test_ezviz_lan_services_switch_set_payload_rejects_invalid_values() -> None:
    with pytest.raises(PyEzvizError, match="web"):
        ezviz_lan_services_switch_set_payload(None, web=2)
    with pytest.raises(PyEzvizError, match="rtsp"):
        ezviz_lan_services_switch_set_payload(None, rtsp="1")  # type: ignore[arg-type]


def test_ezviz_lan_services_switch_state_parses_values() -> None:
    state = ezviz_lan_services_switch_state(
        '{"servicesSwitch":{"hiksdk":1,"web":0,"rtsp":1}}'
    )

    assert state.hiksdk == 1
    assert state.hiksdk_enabled is True
    assert state.web == 0
    assert state.web_enabled is False
    assert state.rtsp == 1
    assert state.raw == {"servicesSwitch": {"hiksdk": 1, "web": 0, "rtsp": 1}}


@pytest.mark.parametrize(
    ("response", "succeeded"),
    (
        ({"statusCode": 1}, True),
        ({"statusCode": 0}, False),
        ('{"statusCode":1}', True),
    ),
)
def test_ezviz_lan_services_switch_succeeded_matches_hcnetutil(
    response: dict[str, int] | str, succeeded: bool
) -> None:
    assert ezviz_lan_services_switch_succeeded(response) is succeeded


def test_ezviz_lan_services_switch_succeeded_rejects_invalid_json() -> None:
    with pytest.raises(PyEzvizError):
        ezviz_lan_services_switch_succeeded("not-json")


def test_ezviz_lan_connect_mode_put_request_matches_leave_local_connect() -> None:
    assert HCNETSDK_EZVIZ_CONNECT_MODE_PUT == (
        "PUT /ISAPI/EZVIZ/IPC/System/Network/connectMode?format=json\r\n"
    )
    assert ezviz_lan_connect_mode_payload() == {"ConnectMode": {"mode": 1}}
    assert ezviz_lan_connect_mode_put_request() == (
        HCNETSDK_EZVIZ_CONNECT_MODE_PUT + '{"ConnectMode":{"mode":1}}' + "\r\n"
    )
    assert ezviz_lan_connect_mode_put_config().request == (
        ezviz_lan_connect_mode_put_request()
    )


def test_ezviz_lan_net_config_upload_request_matches_hcnetutil() -> None:
    payload = ezviz_lan_net_config_and_voice_upload_payload(
        ip="192.0.2.20",
        port=4567,
        bssid="00:11:22:33:44:55",
        ssid="Test WiFi",
        passwd="encrypted-pass",
        security=4,
    )

    assert HCNETSDK_EZVIZ_NET_CONFIG_UPLOAD_PUT == (
        "PUT /ISAPI/EZVIZ/IPC/System/netConfigAndVoiceFileUpload?format=json\r\n"
    )
    assert payload == {
        "NetConfigAndVoiceFileUpload": {
            "ip": "192.0.2.20",
            "port": 4567,
            "bssid": "00:11:22:33:44:55",
            "ssid": "Test WiFi",
            "passwd": "encrypted-pass",
            "security": 4,
        }
    }
    request = ezviz_lan_net_config_and_voice_upload_put_request(
        ip="192.0.2.20",
        port=4567,
        bssid="00:11:22:33:44:55",
        ssid="Test WiFi",
        passwd="encrypted-pass",
        security=4,
    )

    assert request == (
        HCNETSDK_EZVIZ_NET_CONFIG_UPLOAD_PUT
        + '{"NetConfigAndVoiceFileUpload":{"ip":"192.0.2.20","port":4567,'
        + '"bssid":"00:11:22:33:44:55","ssid":"Test WiFi",'
        + '"passwd":"encrypted-pass","security":4}}'
        + "\r\n"
    )
    assert ezviz_lan_net_config_and_voice_upload_put_config(
        ip="192.0.2.20",
        port=4567,
        bssid="00:11:22:33:44:55",
        ssid="Test WiFi",
        passwd="encrypted-pass",
        security=4,
    ).request == request


def test_hcnetsdk_dvr_config_request_models_get_and_set_shapes() -> None:
    get_request = hcnetsdk_dvr_config_get_request(
        42,
        HcNetSdkDvrCommand.GET_WIFI_CFG,
        structure="NET_DVR_WIFI_CFG",
    )
    set_request = hcnetsdk_dvr_config_set_request(
        42,
        HcNetSdkDvrCommand.SET_WIFI_CFG,
        structure="NET_DVR_WIFI_CFG",
        field_updates={"dwMode": 1},
        read_before_write=True,
    )

    assert HCNETSDK_GET_DVR_CONFIG == "NET_DVR_GetDVRConfig"
    assert HCNETSDK_SET_DVR_CONFIG == "NET_DVR_SetDVRConfig"
    assert HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG == 3398
    assert HcNetSdkDvrCommand.SET_EZVIZ_ACCESS_CFG == 3399
    assert get_request == HcNetSdkDvrConfigRequest(
        login_id=42,
        command=HcNetSdkDvrCommand.GET_WIFI_CFG,
        channel=-1,
        structure="NET_DVR_WIFI_CFG",
        api=HCNETSDK_GET_DVR_CONFIG,
    )
    assert get_request.to_native_args_hint() == {
        "api": HCNETSDK_GET_DVR_CONFIG,
        "lUserID": 42,
        "dwCommand": 307,
        "lChannel": -1,
        "structure": "NET_DVR_WIFI_CFG",
        "lpOutBuffer": "<NET_DVR_WIFI_CFG>",
        "dwOutBufferSize": "sizeof(NET_DVR_WIFI_CFG)",
        "lpBytesReturned": "<bytes-returned>",
    }
    assert set_request.to_native_args_hint() == {
        "api": HCNETSDK_SET_DVR_CONFIG,
        "lUserID": 42,
        "dwCommand": 306,
        "lChannel": -1,
        "structure": "NET_DVR_WIFI_CFG",
        "lpInBuffer": "<NET_DVR_WIFI_CFG>",
        "dwInBufferSize": "sizeof(NET_DVR_WIFI_CFG)",
        "fieldUpdates": {"dwMode": 1},
        "readBeforeWrite": True,
    }


def test_hcnetsdk_dvr_config_command_port_template_uses_traced_hd_config() -> None:
    request = ezviz_lan_hd_config_request(42)
    template = hcnetsdk_dvr_config_command_port_template(request)
    ap_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_wifi_ap_info_list_request(42)
    )
    wifi_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_wifi_get_config_request(42)
    )
    camera_param_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_video_effect_get_config_request(42)
    )
    wifi_status_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_wifi_connect_status_request(42, channel=0)
    )
    audio_input_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_audio_input_get_config_request(42, 1)
    )
    audio_output_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_audioout_volume_get_config_request(42, 1)
    )
    compression_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_video_coding_get_config_request(42, 1)
    )
    pic_v30_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_pic_config_v30_get_request(42, 1)
    )
    pic_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_pic_config_get_request(42, 1)
    )
    explicit = hcnetsdk_dvr_config_command_port_template(
        request,
        command_id=0x123456,
        body_tail=COMMAND_PORT_TRACE_BODY_TAIL,
    )

    assert template.command_id == 0x111050
    assert template.body_tail == COMMAND_PORT_EMPTY_BODY_TAIL
    assert template.name == "NET_DVR_GetDVRConfig:1054"
    assert ap_template.command_id == 0x20140
    assert ap_template.body_tail == COMMAND_PORT_EMPTY_BODY_TAIL
    assert ap_template.name == "NET_DVR_GetDVRConfig:305"
    assert wifi_template.command_id == 0x20141
    assert wifi_template.body_tail == COMMAND_PORT_EMPTY_BODY_TAIL
    assert wifi_template.name == "NET_DVR_GetDVRConfig:307"
    assert camera_param_template.command_id == 0x111096
    assert camera_param_template.body_tail == COMMAND_PORT_EMPTY_BODY_TAIL
    assert camera_param_template.name == "NET_DVR_GetDVRConfig:1067"
    assert wifi_status_template.command_id == 0x20145
    assert wifi_status_template.body_tail == (0).to_bytes(4, "big")
    assert audio_input_template.command_id == 0x113201
    assert audio_input_template.body_tail == (1).to_bytes(4, "big")
    assert audio_output_template.command_id == 0x113026
    assert audio_output_template.body_tail == (1).to_bytes(4, "big")
    assert compression_template.command_id == 0x110040
    assert compression_template.body_tail == (1).to_bytes(4, "big")
    assert pic_v30_template.command_id == 0x110010
    assert pic_v30_template.body_tail == (1).to_bytes(4, "big")
    assert pic_v30_template.name == "NET_DVR_GetDVRConfig:1002"
    assert pic_template.command_id == 0x110010
    assert pic_template.body_tail == (1).to_bytes(4, "big")
    access_template = hcnetsdk_dvr_config_command_port_template(
        ezviz_lan_ezviz_access_get_config_request(42)
    )
    assert access_template.command_id == 0x113420
    assert access_template.body_tail == COMMAND_PORT_EMPTY_BODY_TAIL
    assert access_template.name == "NET_DVR_GetDVRConfig:3398"
    assert explicit.command_id == 0x123456
    assert explicit.body_tail == COMMAND_PORT_TRACE_BODY_TAIL

    with pytest.raises(PyEzvizError, match="requires a channel"):
        hcnetsdk_dvr_config_command_port_template(
            hcnetsdk_dvr_config_get_request(
                42,
                HcNetSdkDvrCommand.GET_COMPRESSION_CFG_V30,
                structure="NET_DVR_COMPRESSIONCFG_V30",
            )
        )
    with pytest.raises(PyEzvizError, match="too large"):
        hcnetsdk_dvr_config_command_port_template(
            hcnetsdk_dvr_config_get_request(
                42,
                HcNetSdkDvrCommand.GET_COMPRESSION_CFG_V30,
                channel=0x100000000,
                structure="NET_DVR_COMPRESSIONCFG_V30",
            )
        )
    with pytest.raises(PyEzvizError, match=r"camera-param.*channel 1"):
        hcnetsdk_dvr_config_command_port_template(
            ezviz_lan_video_effect_get_config_request(42, channel=2)
        )


@pytest.mark.parametrize(
    ("command", "channel", "structure", "command_id", "body_tail"),
    [
        (
            HcNetSdkDvrCommand.GET_NET_CFG,
            -1,
            "NET_DVR_NETCFG_V30",
            0x110000,
            COMMAND_PORT_EMPTY_BODY_TAIL,
        ),
        (
            HcNetSdkDvrCommand.GET_RECORD_CFG_V30,
            1,
            "NET_DVR_RECORD_V30",
            0x110020,
            (1).to_bytes(4, "big"),
        ),
        (
            HcNetSdkDvrCommand.GET_USER_CFG_V30,
            -1,
            "NET_DVR_USER_V30",
            0x110030,
            COMMAND_PORT_EMPTY_BODY_TAIL,
        ),
        (
            HcNetSdkDvrCommand.GET_TIME_CFG,
            -1,
            "NET_DVR_TIME",
            0x20500,
            COMMAND_PORT_EMPTY_BODY_TAIL,
        ),
        (
            HcNetSdkDvrCommand.GET_NTP_CFG,
            -1,
            "NET_DVR_NTPPARA",
            0x20112,
            COMMAND_PORT_EMPTY_BODY_TAIL,
        ),
        (
            HcNetSdkDvrCommand.GET_PIC_CFG_V30,
            1,
            "NET_DVR_PICCFG_V30",
            0x110010,
            (1).to_bytes(4, "big"),
        ),
        (
            HcNetSdkDvrCommand.GET_DEVICE_CFG_V40,
            -1,
            "NET_DVR_DEVICECFG_V40",
            0x1110C2,
            COMMAND_PORT_EMPTY_BODY_TAIL,
        ),
    ],
)
def test_hcnetsdk_dvr_config_command_port_template_uses_raw_traced_mappings(
    command: HcNetSdkDvrCommand,
    channel: int,
    structure: str,
    command_id: int,
    body_tail: bytes,
) -> None:
    template = hcnetsdk_dvr_config_command_port_template(
        hcnetsdk_dvr_config_get_request(
            42,
            command,
            channel=channel,
            structure=structure,
        )
    )

    assert template.command_id == command_id
    assert template.body_tail == body_tail
    assert template.name == f"NET_DVR_GetDVRConfig:{int(command)}"


def test_ezviz_lan_time_ntp_and_device_config_request_shapes() -> None:
    time_request = ezviz_lan_time_get_config_request(42)
    ntp_request = ezviz_lan_ntp_get_config_request(42)
    device_request = ezviz_lan_device_config_v40_request(42)
    net_request = ezviz_lan_net_config_v30_request(42)
    record_request = ezviz_lan_record_config_v30_request(42)

    assert time_request.to_native_args_hint()["dwCommand"] == 118
    assert time_request.to_native_args_hint()["structure"] == "NET_DVR_TIME"
    assert ntp_request.to_native_args_hint()["dwCommand"] == 224
    assert ntp_request.to_native_args_hint()["structure"] == "NET_DVR_NTPPARA"
    assert device_request.to_native_args_hint()["dwCommand"] == 1100
    assert (
        device_request.to_native_args_hint()["structure"]
        == "NET_DVR_DEVICECFG_V40"
    )
    assert net_request.to_native_args_hint()["dwCommand"] == 1000
    assert net_request.to_native_args_hint()["structure"] == "NET_DVR_NETCFG_V30"
    assert record_request.to_native_args_hint()["dwCommand"] == 1004
    assert record_request.to_native_args_hint()["lChannel"] == 1
    assert record_request.to_native_args_hint()["structure"] == "NET_DVR_RECORD_V30"


def test_hcnetsdk_dvr_config_command_port_template_rejects_untraced_or_set() -> None:
    with pytest.raises(PyEzvizError, match="command-port id is unknown"):
        hcnetsdk_dvr_config_command_port_template(
            hcnetsdk_dvr_config_get_request(
                42,
                HcNetSdkDvrCommand.GET_DEVICE_CFG,
                structure="NET_DVR_DEVICECFG",
            )
        )

    with pytest.raises(PyEzvizError, match="GET only"):
        hcnetsdk_dvr_config_command_port_template(
            ezviz_lan_wifi_set_config_request(42, ssid="Test")
        )


def test_hcnetsdk_get_dvr_config_command_port_returns_binary_body() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64
    hd_config_body = b"\x00\x00\x12\x98" + (b"\x00" * 4756)
    sockets = [
        _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        ),
        _FakeSocket([build_hcnetsdk_tcp_frame(hd_config_body)]),
    ]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == COMMAND_PORT_DEFAULT_TIMEOUT
        return sockets.pop(0)

    output = hcnetsdk_get_dvr_config_command_port(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        ezviz_lan_hd_config_request(42),
        local_ip="192.0.2.56",
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    assert output == hd_config_body


def test_ezviz_lan_wifi_request_shapes_match_apk_setters() -> None:
    patch = ezviz_lan_wifi_station_patch(
        ssid=b"abcdefghijklmnopqrstuvwxyz0123456789",
        password="secret",
        mac="00:11:22:33:44:55",
    )
    request = ezviz_lan_wifi_set_config_request(
        42,
        ssid="Test WiFi",
        password="secret",
        mac="00:11:22:33:44:55",
    )
    hint = request.to_native_args_hint()

    assert patch == {
        "dwMode": 0,
        "sEssid": b"abcdefghijklmnopqrstuvwxyz012345",
        "sEssidLength": 32,
        "dwSecurity": 4,
        "struEtherNet.byMACAddr": b"\x00\x11\x22\x33\x44\x55",
        "wpa_psk.dwKeyLength": 6,
        "wpa_psk.byKeyType": 0,
        "wpa_psk.sKeyInfo": "<password-bytes>",
        "wpa_psk.sKeyInfoLength": 6,
    }
    assert ezviz_lan_wifi_get_config_request(42).to_native_args_hint()[
        "dwCommand"
    ] == HcNetSdkDvrCommand.GET_WIFI_CFG
    assert ezviz_lan_wifi_ap_info_list_request(42).to_native_args_hint()[
        "structure"
    ] == "NET_DVR_AP_INFO_LIST"
    assert ezviz_lan_wifi_connect_status_request(42).to_native_args_hint() == {
        "api": HCNETSDK_GET_DVR_CONFIG,
        "lUserID": 42,
        "dwCommand": 310,
        "lChannel": 0,
        "structure": "NET_DVR_WIFI_CONNECT_STATUS",
        "lpOutBuffer": "<NET_DVR_WIFI_CONNECT_STATUS>",
        "dwOutBufferSize": "sizeof(NET_DVR_WIFI_CONNECT_STATUS)",
        "lpBytesReturned": "<bytes-returned>",
    }
    assert hint["dwCommand"] == HcNetSdkDvrCommand.SET_WIFI_CFG
    assert hint["readBeforeWrite"] is True
    assert hint["fieldUpdates"]["sEssid"] == EXPECTED_TEST_WIFI_SSID_BYTES
    assert hint["fieldUpdates"]["wpa_psk.sKeyInfo"] == "<password-bytes>"
    assert ezviz_lan_wifi_work_mode_update_request(42, 1).to_native_args_hint()[
        "fieldUpdates"
    ] == {"dwMode": 1}


def test_ezviz_lan_wifi_ap_info_list_parses_native_buffer() -> None:
    entry_1 = (
        b"HomeWifi-2G".ljust(36, b"\x00")
        + (4).to_bytes(4, "big")
        + (11).to_bytes(4, "big")
        + (84).to_bytes(4, "big")
        + (150).to_bytes(4, "big")
    )
    entry_2 = (
        b"Guest".ljust(36, b"\x00")
        + (0).to_bytes(4, "big")
        + (6).to_bytes(4, "big")
        + (42).to_bytes(4, "big")
        + (150).to_bytes(4, "big")
    )
    payload = (112).to_bytes(4, "big") + (2).to_bytes(4, "big") + entry_1 + entry_2

    entries = ezviz_lan_wifi_ap_info_list(payload)

    assert [entry.ssid for entry in entries] == ["HomeWifi-2G", "Guest"]
    assert entries[0].security == 4
    assert entries[0].channel == 11
    assert entries[0].signal_strength == 84
    assert entries[0].extra == 150


def test_ezviz_lan_wifi_ap_info_list_respects_declared_size() -> None:
    entry = (
        b"HomeWifi-2G".ljust(36, b"\x00")
        + (4).to_bytes(4, "big")
        + (11).to_bytes(4, "big")
        + (84).to_bytes(4, "big")
        + (150).to_bytes(4, "big")
    )
    payload = (60).to_bytes(4, "big") + (1).to_bytes(4, "big") + entry

    assert len(payload) == 60
    assert ezviz_lan_wifi_ap_info_list(payload + b"\x00" * 32) == (
        EzvizLanWifiApInfo(
            ssid="HomeWifi-2G",
            security=4,
            channel=11,
            signal_strength=84,
            extra=150,
        ),
    )

    with pytest.raises(PyEzvizError, match="count exceeds response size"):
        ezviz_lan_wifi_ap_info_list(
            (60).to_bytes(4, "big") + (2).to_bytes(4, "big") + entry + b"\x00" * 52
        )


def test_ezviz_lan_hd_config_respects_traced_native_size() -> None:
    payload = (4760).to_bytes(4, "big") + b"\x00" * 4756

    assert ezviz_lan_hd_config(payload + b"\xff" * 8) == EzvizLanHdConfig(
        declared_size=4760,
        raw=payload,
        disk_count=0,
        disks=(),
    )

    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_hd_config((4760).to_bytes(4, "big") + b"\x00" * 32)

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_hd_config(b"\x00\x00\x00")


def test_ezviz_lan_hd_config_parses_disk_table() -> None:
    disk = bytearray(144)
    disk[0:4] = (1).to_bytes(4, "big")
    disk[4:8] = (128000).to_bytes(4, "big")
    disk[8:12] = (64000).to_bytes(4, "big")
    disk[12:16] = (2).to_bytes(4, "big")
    disk[16] = 3
    disk[17] = 4
    disk[18] = 5
    disk[20:24] = (6).to_bytes(4, "big")
    disk[24] = 1
    disk[28:32] = (7).to_bytes(4, "big")
    disk[32:36] = (8000).to_bytes(4, "big")
    disk[36:40] = (4000).to_bytes(4, "big")
    payload = (
        (4760).to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + bytes(disk)
        + b"\x00" * (4760 - 8 - 144)
    )

    parsed = ezviz_lan_hd_config(payload)

    assert parsed == EzvizLanHdConfig(
        declared_size=4760,
        raw=payload,
        disk_count=1,
        disks=(
            EzvizLanHdDiskConfig(
                hd_no=1,
                capacity=128000,
                free_space=64000,
                status=2,
                attribute=3,
                hd_type=4,
                disk_driver=5,
                group=6,
                recycling=1,
                storage_type=7,
                picture_capacity=8000,
                free_picture_space=4000,
            ),
        ),
    )


def test_ezviz_lan_hd_config_rejects_malformed_disk_tables() -> None:
    with pytest.raises(PyEzvizError, match="disk count"):
        ezviz_lan_hd_config(
            (4760).to_bytes(4, "big")
            + (34).to_bytes(4, "big")
            + b"\x00" * (4760 - 8)
        )

    with pytest.raises(PyEzvizError, match="disk table"):
        ezviz_lan_hd_config(
            (152).to_bytes(4, "big") + (2).to_bytes(4, "big") + b"\x00" * 144
        )


def test_ezviz_lan_camera_param_config_parses_traced_native_buffer() -> None:
    payload = bytes.fromhex(
        "00000098"
        "0a141e28"
        "32010203"
        "64000000"
        "00000000"
        "01000000"
        "00000000"
        "01320000"
        "00009c40"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00320000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "02000000"
        "00020300"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "01323232"
        "00000000"
        "00010000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
    )

    parsed = ezviz_lan_camera_param_config(payload + b"\x99" * 8)

    assert parsed == EzvizLanCameraParamConfig(
        declared_size=152,
        brightness=10,
        contrast=20,
        sharpness=30,
        saturation=40,
        hue=50,
        video_effect_enabled=1,
        light_inhibit_level=2,
        gray_level=3,
        raw=payload,
    )
    assert parsed.white_balance_mode == 1
    assert parsed.exposure_mode == 1
    assert parsed.power_line_frequency_hz == 50
    assert parsed.mirror_mode == 0
    assert parsed.wdr_enabled == 0
    assert parsed.wdr_level_1 == 50
    assert parsed.wdr_level_2 == 0
    assert parsed.wdr_contrast_level == 0
    assert parsed.day_night_filter_type == 2
    assert parsed.day_night_schedule_enabled == 0
    assert parsed.day_night_begin_time == (0, 0, 0)
    assert parsed.day_night_end_time == (0, 0, 0)
    assert parsed.day_to_night_filter_level == 0
    assert parsed.night_to_day_filter_level == 2
    assert parsed.day_night_filter_time == 3
    assert parsed.day_night_alarm_trigger_state == 0
    assert parsed.backlight_mode == 0
    assert parsed.backlight_level == 0

    subset = ezviz_lan_camera_param_config((12).to_bytes(4, "big") + b"\x00" * 8)
    assert subset.wdr_enabled is None
    assert subset.day_night_begin_time is None
    assert subset.backlight_mode is None

    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_camera_param_config((152).to_bytes(4, "big") + b"\x00" * 32)

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_camera_param_config(b"\x00\x00\x00")


def test_ezviz_lan_time_ntp_and_device_config_parsers() -> None:
    time_payload = b"".join(
        value.to_bytes(4, "big")
        for value in (2026, 6, 21, 15, 47, 8)
    )
    ntp_payload = (
        b"time.example.net".ljust(64, b"\x00")
        + (60).to_bytes(2, "big")
        + b"\x01\x02\x1e\x00"
        + (123).to_bytes(2, "big")
        + b"\x00" * 8
    )
    device_payload = bytearray(180)
    device_payload[0:4] = (180).to_bytes(4, "big")
    device_payload[4:36] = b"ExampleCam".ljust(32, b"\x00")
    device_payload[36:40] = (88).to_bytes(4, "big")
    device_payload[40:44] = (1).to_bytes(4, "big")
    device_payload[44:92] = b"SERIAL123".ljust(48, b"\x00")
    device_payload[92:96] = (84082688).to_bytes(4, "big")
    device_payload[96:100] = (1575691).to_bytes(4, "big")
    device_payload[100:104] = (458752).to_bytes(4, "big")
    device_payload[104:108] = (132319761).to_bytes(4, "big")
    device_payload[108:112] = (3).to_bytes(4, "big")
    device_payload[112:116] = (2).to_bytes(4, "big")
    device_payload[116] = 4
    device_payload[117] = 5
    device_payload[118] = 6
    device_payload[119] = 7
    device_payload[120] = 1
    device_payload[121] = 8
    device_payload[122] = 1
    device_payload[123] = 9
    device_payload[124] = 1
    device_payload[125] = 1
    device_payload[130] = 1
    device_payload[131] = 2
    device_payload[138:140] = (31).to_bytes(2, "big")
    device_payload[140:164] = b"IPC".ljust(24, b"\x00")
    device = bytes(device_payload)

    assert ezviz_lan_time_config(time_payload + b"\xff") == HcNetSdkTime(
        2026,
        6,
        21,
        15,
        47,
        8,
    )
    assert ezviz_lan_ntp_config(ntp_payload + b"\xff") == EzvizLanNtpConfig(
        ntp_server="time.example.net",
        interval_minutes=60,
        enabled=1,
        time_difference_hours=2,
        time_difference_minutes=30,
        ntp_port=123,
        raw=ntp_payload,
    )
    assert ezviz_lan_device_config_v40(device + b"\xff") == (
        EzvizLanDeviceConfigV40(
            declared_size=180,
            device_name="ExampleCam",
            dvr_id=88,
            recycle_record=1,
            serial_number="SERIAL123",
            software_version=84082688,
            software_build_date=1575691,
            dsp_software_version=458752,
            dsp_software_build_date=132319761,
            panel_version=3,
            hardware_version=2,
            alarm_in_port_count=4,
            alarm_out_port_count=5,
            rs232_count=6,
            rs485_count=7,
            network_port_count=1,
            disk_control_count=8,
            disk_count=1,
            dvr_type=9,
            channel_count=1,
            start_channel=1,
            audio_count=1,
            ip_channel_count=2,
            device_type=31,
            device_type_name="IPC",
            raw=device,
        )
    )

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_time_config(b"\x00")
    with pytest.raises(PyEzvizError, match="month"):
        ezviz_lan_time_config(
            b"".join(
                value.to_bytes(4, "big")
                for value in (2026, 13, 21, 15, 47, 8)
            )
        )
    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_ntp_config(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_device_config_v40((180).to_bytes(4, "big") + b"\x00" * 32)
    with pytest.raises(PyEzvizError, match="too small"):
        ezviz_lan_device_config_v40((12).to_bytes(4, "big") + b"\x00" * 160)


def test_ezviz_lan_net_config_v30_parser_matches_traced_layout() -> None:
    raw = _net_config_v30_payload()

    parsed = ezviz_lan_net_config_v30(raw + b"\xff")

    assert parsed == EzvizLanNetConfigV30(
        declared_size=492,
        ethernet=(
            EzvizLanNetInterfaceConfig(
                ip_address="192.0.2.10",
                subnet_mask="255.255.255.0",
                net_interface=1,
                port=8000,
                mtu=1500,
                mac_address="00:11:22:33:44:55",
            ),
            EzvizLanNetInterfaceConfig(
                ip_address="198.51.100.20",
                subnet_mask="255.255.0.0",
                net_interface=2,
                port=9000,
                mtu=1400,
                mac_address="aa:bb:cc:dd:ee:ff",
            ),
        ),
        manage_host_ip="203.0.113.10",
        manage_host_port=7300,
        ip_server_ip="203.0.113.11",
        multicast_ip="239.0.0.1",
        gateway_ip="192.0.2.1",
        nfs_ip="",
        raw=raw,
    )

    assert "EXCLUDED" not in repr(parsed)

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_net_config_v30(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_net_config_v30((492).to_bytes(4, "big") + b"\x00" * 32)
    with pytest.raises(PyEzvizError, match="Unsupported"):
        ezviz_lan_net_config_v30((12).to_bytes(4, "big") + b"\x00" * 180)


def test_ezviz_lan_net_config_v30_parser_accepts_binary_ipv4_fields() -> None:
    payload = bytearray(_net_config_v30_payload())
    # Bytes that happen to be printable are still a binary little-endian DWORD.
    payload[4:8] = b"ABCD"
    payload[20:24] = b"JUNK"  # not the mask
    payload[28:32] = bytes((0, 255, 255, 255))
    payload[180:184] = bytes((1, 2, 0, 192))

    parsed = ezviz_lan_net_config_v30(bytes(payload))

    assert parsed.ethernet[0].ip_address == "68.67.66.65"
    assert parsed.ethernet[0].subnet_mask == "255.255.255.0"
    assert parsed.manage_host_ip == "192.0.2.1"


def test_net_config_v30_keeps_empty_slot_and_ignores_reserved_bytes() -> None:
    payload = bytearray(_net_config_v30_payload())
    payload[68:132] = bytes(64)
    payload[168:180] = b"198.51.100.9"  # old parser mislabeled this reserved field NFS
    payload[268:332] = b"resolver.example".ljust(64, b"\0")

    parsed = ezviz_lan_net_config_v30(payload)

    assert len(parsed.ethernet) == 2
    assert parsed.ethernet[1] == EzvizLanNetInterfaceConfig("", "", 0, 0, 0, "")
    assert parsed.ip_server_ip == "resolver.example"
    assert parsed.nfs_ip == ""


@pytest.mark.parametrize("size", [184, 491, 493, 1956])
def test_net_config_v30_refuses_other_declared_layouts(size: int) -> None:
    with pytest.raises(PyEzvizError, match="Unsupported"):
        ezviz_lan_net_config_v30(size.to_bytes(4, "big") + bytes(size - 4))


def test_ezviz_lan_size_prefixed_dvr_parsers_accept_shifted_size_words() -> None:
    entry = (
        b"LabWifi".ljust(36, b"\x00")
        + (4).to_bytes(4, "big")
        + (11).to_bytes(4, "big")
        + (84).to_bytes(4, "big")
        + (150).to_bytes(4, "big")
    )
    wifi_ap = (60).to_bytes(4, "big") + (1).to_bytes(4, "big") + entry
    hd = (8).to_bytes(4, "big") + (0).to_bytes(4, "big")
    camera = (12).to_bytes(4, "big") + bytes([10, 20, 30, 40, 50, 1, 2, 3])
    device = bytearray(180)
    device[0:4] = (180).to_bytes(4, "big")
    device[4:36] = b"ShiftedCam".ljust(32, b"\x00")

    assert ezviz_lan_wifi_ap_info_list(
        _shifted_size_word_payload(wifi_ap)
    )[0].ssid == "LabWifi"
    assert (
        ezviz_lan_net_config_v30(
            _shifted_size_word_payload(_net_config_v30_payload())
        ).declared_size
        == 492
    )
    assert (
        ezviz_lan_device_config_v40(
            _shifted_size_word_payload(bytes(device))
        ).device_name
        == "ShiftedCam"
    )
    assert (
        ezviz_lan_record_config_v30(
            _shifted_size_word_payload(_record_config_v30_payload())
        ).declared_size
        == 508
    )
    assert ezviz_lan_hd_config(_shifted_size_word_payload(hd)).disk_count == 0
    assert (
        ezviz_lan_camera_param_config(
            _shifted_size_word_payload(camera)
        ).brightness
        == 10
    )
    assert (
        ezviz_lan_compression_config(
            _shifted_size_word_payload(_compression_config_v30_payload())
        ).declared_size
        == 116
    )
    assert (
        ezviz_lan_picture_config(
            _shifted_size_word_payload(_picture_config_v40_payload())
        ).channel_name
        == "EZVIZ"
    )


def test_ezviz_lan_sensitive_dvr_config_summaries_do_not_decode_values() -> None:
    wifi = (236).to_bytes(4, "big") + bytes(range(1, 236)) + b"\xff\xff"
    access = (516).to_bytes(4, "big") + b"\x01\x02\x03" + b"\x00" * 509
    shifted_access = bytes.fromhex("02040000") + b"\x01\x02\x03" + b"\x00" * 509
    user = _user_config_v30_payload()
    user_declared_size = int.from_bytes(user[0:4], "big")

    assert ezviz_lan_wifi_config_summary(wifi) == EzvizLanDvrConfigSummary(
        command=HcNetSdkDvrCommand.GET_WIFI_CFG,
        structure="NET_DVR_WIFI_CFG",
        declared_size=236,
        effective_size=236,
        raw_length=241,
        trailing_bytes=5,
        nonzero_bytes=233,
    )
    assert ezviz_lan_ezviz_access_config_summary(access) == EzvizLanDvrConfigSummary(
        command=HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG,
        structure="NET_DVR_EZVIZ_ACCESS_CFG",
        declared_size=516,
        effective_size=516,
        raw_length=516,
        trailing_bytes=0,
        nonzero_bytes=5,
    )
    assert ezviz_lan_ezviz_access_config_summary(
        shifted_access
    ) == EzvizLanDvrConfigSummary(
        command=HcNetSdkDvrCommand.GET_EZVIZ_ACCESS_CFG,
        structure="NET_DVR_EZVIZ_ACCESS_CFG",
        declared_size=516,
        effective_size=516,
        raw_length=516,
        trailing_bytes=0,
        nonzero_bytes=5,
    )
    assert ezviz_lan_user_config_v30_summary(user) == EzvizLanDvrConfigSummary(
        command=HcNetSdkDvrCommand.GET_USER_CFG_V30,
        structure="NET_DVR_USER_V30",
        declared_size=user_declared_size,
        effective_size=user_declared_size,
        raw_length=len(user),
        trailing_bytes=0,
        nonzero_bytes=sum(1 for value in user if value),
    )
    assert ezviz_lan_dvr_config_summary(
        b"\x00\x00\x00\x00\x01\x00",
        command=123,
        structure="GENERIC_CFG",
    ) == EzvizLanDvrConfigSummary(
        command=123,
        structure="GENERIC_CFG",
        declared_size=0,
        effective_size=6,
        raw_length=6,
        trailing_bytes=0,
        nonzero_bytes=1,
    )

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_wifi_config_summary(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_ezviz_access_config_summary(
            (516).to_bytes(4, "big") + b"\x00" * 32
        )
    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_user_config_v30_summary(b"\x00")


def test_ezviz_lan_ezviz_access_config_parser_decodes_redacted_fields() -> None:
    raw = _ezviz_access_config_payload()

    assert ezviz_lan_ezviz_access_config(raw + b"\xff") == (
        EzvizLanEzvizAccessConfig(
            declared_size=516,
            enabled=1,
            device_status=2,
            allow_redirect=1,
            domain_name="dev.ezvizlife.com",
            verification_code_present=True,
            net_mode=3,
            raw_length=517,
            trailing_bytes=1,
        )
    )
    assert ezviz_lan_ezviz_access_config(
        _shifted_size_word_payload(raw)
    ) == EzvizLanEzvizAccessConfig(
        declared_size=516,
        enabled=1,
        device_status=2,
        allow_redirect=1,
        domain_name="dev.ezvizlife.com",
        verification_code_present=True,
        net_mode=3,
        raw_length=516,
        trailing_bytes=0,
    )

    empty_verification = bytearray(raw)
    empty_verification[72:104] = b"\x00" * 32
    assert (
        ezviz_lan_ezviz_access_config(bytes(empty_verification))
        .verification_code_present
        is False
    )

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_ezviz_access_config(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_ezviz_access_config((516).to_bytes(4, "big") + b"\x00" * 32)
    with pytest.raises(PyEzvizError, match="declared size is too small"):
        ezviz_lan_ezviz_access_config((104).to_bytes(4, "big") + b"\x00" * 512)


def test_ezviz_lan_user_config_v30_parser_decodes_sensitive_values() -> None:
    raw = _user_config_v30_payload()

    parsed = ezviz_lan_user_config_v30(raw + b"\xff")
    active = parsed.active_users

    assert isinstance(parsed, EzvizLanUserConfigV30)
    assert parsed.declared_size == len(raw)
    assert parsed.raw_length == len(raw) + 1
    assert parsed.trailing_bytes == 1
    assert len(parsed.users) == 2
    assert len(active) == 1
    assert active[0] == EzvizLanUserConfigV30Entry(
        index=0,
        username="admin",
        password="fixture-pass",
        password_bytes=b"fixture-pass",
        local_rights=(1, 0, 0, 1) + (0,) * 28,
        remote_rights=(1,) + (0,) * 31,
        net_preview_rights=(1,) + (0,) * 63,
        local_playback_rights=(1,) + (0,) * 63,
        net_playback_rights=(1,) + (0,) * 63,
        local_record_rights=(1,) + (0,) * 63,
        net_record_rights=(1,) + (0,) * 63,
        local_ptz_rights=(1,) + (0,) * 63,
        net_ptz_rights=(1,) + (0,) * 63,
        local_backup_rights=(1,) + (0,) * 63,
        user_ipv4="192.0.2.50",
        user_ipv6="2001:db8::50",
        mac_address="02:00:00:00:00:50",
        priority=3,
        reserved=b"reserved".ljust(17, b"\x00"),
    )
    assert "fixture-pass" not in repr(active[0])
    assert parsed.users[1].is_active is False

    shifted = ezviz_lan_user_config_v30(_shifted_size_word_payload(raw) + b"\xee")

    assert shifted.declared_size == len(raw)
    assert shifted.raw_length == len(raw) + 1
    assert shifted.trailing_bytes == 1
    assert shifted.active_users[0].username == "admin"
    assert shifted.active_users[0].password == "fixture-pass"

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_user_config_v30(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_user_config_v30(len(raw).to_bytes(4, "big") + b"\x00" * 64)
    with pytest.raises(PyEzvizError, match="misaligned"):
        ezviz_lan_user_config_v30(
            (len(raw) + 1).to_bytes(4, "big") + raw[4:] + b"\x00"
        )


def test_ezviz_lan_record_config_v30_parser_matches_traced_layout() -> None:
    raw = _record_config_v30_payload()

    parsed = ezviz_lan_record_config_v30(raw + b"\xff")

    assert parsed == EzvizLanRecordConfigV30(
        declared_size=508,
        record_enabled=1,
        all_day=(
            EzvizLanRecordDayConfig(day_index=0, all_day_record=1, record_type=2),
            *(
                EzvizLanRecordDayConfig(
                    day_index=index,
                    all_day_record=0,
                    record_type=0,
                )
                for index in range(1, 7)
            ),
        ),
        schedule=parsed.schedule,
        record_time=7,
        pre_record_time=5,
        recorder_duration=30,
        redundancy_record=1,
        audio_record=1,
        stream_type=0,
        passback_record=1,
        lock_duration=15,
        record_backup=1,
        svc_level=2,
        raw=raw,
    )
    assert len(parsed.schedule) == 7
    assert all(len(day) == 8 for day in parsed.schedule)
    assert parsed.schedule[0][0] == EzvizLanRecordScheduleSegment(
        day_index=0,
        segment_index=0,
        start_hour=8,
        start_minute=30,
        stop_hour=9,
        stop_minute=45,
        record_type=3,
    )
    assert parsed.schedule[3][2] == EzvizLanRecordScheduleSegment(
        day_index=3,
        segment_index=2,
        start_hour=22,
        start_minute=0,
        stop_hour=23,
        stop_minute=30,
        record_type=4,
    )

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_record_config_v30(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_record_config_v30((508).to_bytes(4, "big") + b"\x00" * 32)
    with pytest.raises(PyEzvizError, match="too small"):
        ezviz_lan_record_config_v30((12).to_bytes(4, "big") + b"\x00" * 500)


def test_ezviz_lan_dvr_config_parsers_use_traced_native_offsets() -> None:
    wifi_status = bytes.fromhex("000001000100000000000000") + b"\x00" * 244
    audio_input = bytes.fromhex("0050000000000000")
    audio_output = bytes.fromhex("0000004450000000") + b"\x00" * 60
    compression = _compression_config_v30_payload()
    picture = _picture_config_v40_payload()

    assert ezviz_lan_wifi_connect_status(wifi_status + b"\xff") == (
        EzvizLanWifiConnectStatus(
            declared_size=256,
            current_status=1,
            error_code=0,
            raw=wifi_status,
        )
    )
    assert ezviz_lan_audio_input_param(audio_input + b"\xff") == (
        EzvizLanAudioInputParam(
            audio_input_type=0,
            volume=80,
            noise_filter_enabled=0,
            raw=audio_input,
        )
    )
    assert ezviz_lan_audio_output_volume(audio_output + b"\xff") == (
        EzvizLanAudioOutputVolume(
            declared_size=68,
            volume=80,
            raw=audio_output,
        )
    )
    assert ezviz_lan_compression_config(compression + b"\xff") == (
        EzvizLanCompressionConfig(
            declared_size=116,
            stream_type=3,
            resolution=27,
            bitrate_type=0,
            picture_quality=2,
            video_bitrate=23,
            video_frame_rate=14,
            i_frame_interval=60,
            video_encoding_type=1,
            raw=compression,
        )
    )
    parsed_compression = ezviz_lan_compression_config(compression + b"\xff")
    assert parsed_compression.normal_record == EzvizLanCompressionInfoV30(
        stream_type=3,
        resolution=27,
        bitrate_type=0,
        picture_quality=2,
        video_bitrate=23,
        video_frame_rate=14,
        i_frame_interval=60,
        interval_bp_frame=2,
        reserved1=0,
        video_encoding_type=1,
        audio_encoding_type=7,
        video_encoding_complexity=9,
        svc_enabled=0,
        format_type=0,
        audio_bitrate=0,
        stream_smoothing=0,
        audio_sampling_rate=0,
        smart_codec=0,
        depth_map_enabled=0,
        average_video_bitrate=0,
        raw=compression[4:32],
    )
    assert parsed_compression.reserved is not None
    assert parsed_compression.reserved.video_bitrate == 24
    assert parsed_compression.reserved.average_video_bitrate == 21
    assert parsed_compression.event_record is not None
    assert parsed_compression.event_record.smart_codec == 1
    assert parsed_compression.network is not None
    assert parsed_compression.network.depth_map_enabled == 1
    assert parsed_compression.network.video_encoding_type == 4

    parsed_picture = ezviz_lan_picture_config(picture + b"\xff")
    assert parsed_picture == EzvizLanPictureConfig(
        declared_size=1968,
        channel_name="EZVIZ",
        raw=picture,
    )
    assert parsed_picture.video_format == 1
    assert (
        parsed_picture.brightness,
        parsed_picture.contrast,
        parsed_picture.saturation,
        parsed_picture.hue,
    ) == (51, 52, 53, 54)
    assert parsed_picture.show_channel_name == 1
    assert parsed_picture.channel_name_position == (32, 48)
    assert parsed_picture.hide_enabled == 0
    assert parsed_picture.show_osd == 1
    assert parsed_picture.osd_position == (16, 24)
    assert parsed_picture.osd_type == 2
    assert parsed_picture.display_week == 1
    assert parsed_picture.osd_attribute == 3
    assert parsed_picture.hour_osd_type == 1
    assert parsed_picture.font_size == 4
    assert parsed_picture.osd_color_type == 5
    assert parsed_picture.alignment == 6
    assert parsed_picture.osd_millisecond_enabled == 1

    short_picture = ezviz_lan_picture_config(
        (36).to_bytes(4, "big") + b"EZVIZ".ljust(32, b"\x00")
    )
    assert short_picture.video_format is None
    assert short_picture.show_channel_name is None
    assert short_picture.osd_position is None

    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_audio_input_param(b"\x00")
    with pytest.raises(PyEzvizError, match="too short"):
        ezviz_lan_audio_output_volume(b"\x00")
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_wifi_connect_status((256).to_bytes(4, "big") + b"\x00" * 12)
    with pytest.raises(PyEzvizError, match="truncated"):
        ezviz_lan_audio_output_volume((68).to_bytes(4, "big") + b"\x00" * 8)
    with pytest.raises(PyEzvizError, match="declared size is too small"):
        ezviz_lan_compression_config((16).to_bytes(4, "big") + b"\x00" * 32)


def test_ezviz_lan_dvr_config_parsers_accept_live_command_port_size_words() -> None:
    wifi_status = bytes.fromhex("010000000100000000000000") + b"\x00" * 244
    audio_output = bytes.fromhex("0044000054000000") + b"\x00" * 60

    assert ezviz_lan_wifi_connect_status(wifi_status) == (
        EzvizLanWifiConnectStatus(
            declared_size=256,
            current_status=1,
            error_code=0,
            raw=wifi_status,
        )
    )
    assert ezviz_lan_audio_output_volume(audio_output) == (
        EzvizLanAudioOutputVolume(
            declared_size=68,
            volume=84,
            raw=audio_output,
        )
    )


def test_ezviz_lan_wifi_request_rejects_overlong_or_invalid_inputs() -> None:
    with pytest.raises(PyEzvizError, match="password"):
        ezviz_lan_wifi_station_patch(ssid="ssid", password=b"x" * 64)
    with pytest.raises(PyEzvizError, match="MAC"):
        ezviz_lan_wifi_station_patch(ssid="ssid", mac="00:11")
    with pytest.raises(PyEzvizError, match="successful login"):
        HcNetSdkDvrConfigRequest(
            login_id=-1,
            command=HcNetSdkDvrCommand.GET_WIFI_CFG,
            channel=-1,
            structure="NET_DVR_WIFI_CFG",
            api=HCNETSDK_GET_DVR_CONFIG,
        ).to_native_args_hint()


def test_ezviz_lan_ezviz_access_request_matches_local_add_rewrite() -> None:
    get_request = ezviz_lan_ezviz_access_get_config_request(42)
    set_request = ezviz_lan_ezviz_access_set_domain_request(
        42,
        "dev.ezvizru.com",
    )
    replacement_request = ezviz_lan_ezviz_access_replacement_domain_request(
        42,
        b"api.ezvizlife.com\x00\x00",
    )

    assert ezviz_lan_ezviz_access_replacement_domain(
        b"api.ezvizlife.com\x00"
    ) == "api.ezvizru.com"
    assert ezviz_lan_ezviz_access_replacement_domain(None) == "dev.ezvizru.com"
    assert get_request.to_native_args_hint()["dwCommand"] == 3398
    assert get_request.to_native_args_hint()["lChannel"] == 1
    assert set_request.to_native_args_hint()["fieldUpdates"] == {
        "byDomainName": b"dev.ezvizru.com",
        "byDomainNameLength": 15,
    }
    assert replacement_request.to_native_args_hint()["fieldUpdates"][
        "byDomainName"
    ] == EXPECTED_EZVIZ_RU_DOMAIN_BYTES


def test_ezviz_lan_audio_video_and_picture_request_shapes() -> None:
    audio_input = ezviz_lan_audio_input_get_config_request(42, 1)
    audio_output = ezviz_lan_audioout_volume_get_config_request(42, 1)
    input_volume, output_volume = ezviz_lan_audio_volume_update_requests(
        42,
        1,
        input_volume=7,
        output_volume=8,
    )
    video_get = ezviz_lan_video_coding_get_config_request(42, 2)
    video_set = ezviz_lan_video_coding_update_request(
        42,
        2,
        video_encoding_type=1,
        video_frame_rate=25,
        video_bitrate=1024,
    )
    pic_v30_get = ezviz_lan_pic_config_v30_get_request(42, 3)
    pic_get = ezviz_lan_pic_config_get_request(42, 3)
    pic_set = ezviz_lan_pic_config_update_request(
        42,
        3,
        show_osd=1,
        channel_name="Example Camera With A Very Long Name",
    )

    assert audio_input.to_native_args_hint()["dwCommand"] == 3201
    assert audio_output.to_native_args_hint()["dwCommand"] == 3237
    assert input_volume.to_native_args_hint()["fieldUpdates"] == {"byVolume": 7}
    assert output_volume.to_native_args_hint()["fieldUpdates"] == {
        "byAudioOutVolume": 8
    }
    assert video_get.to_native_args_hint()["structure"] == "NET_DVR_COMPRESSIONCFG_V30"
    assert video_set.to_native_args_hint()["fieldUpdates"] == {
        "struNormHighRecordPara.byVideoEncType": 1,
        "struNormHighRecordPara.dwVideoFrameRate": 25,
        "struNormHighRecordPara.dwVideoBitrate": 1024,
    }
    assert pic_v30_get.to_native_args_hint()["dwCommand"] == 1002
    assert pic_v30_get.to_native_args_hint()["structure"] == "NET_DVR_PICCFG_V30"
    assert pic_v30_get.to_native_args_hint()["lChannel"] == 3
    assert pic_get.to_native_args_hint()["dwCommand"] == 6179
    assert pic_set.to_native_args_hint()["fieldUpdates"] == {
        "dwShowOsd": 1,
        "sChanName": b"Example Camera With A Very Long ",
        "sChanNameLength": 32,
    }
    with pytest.raises(PyEzvizError, match="one byte"):
        ezviz_lan_audio_volume_update_requests(42, 1, input_volume=300, output_volume=8)


def test_ezviz_lan_storage_format_request_shapes_match_rn_module() -> None:
    hd_config = ezviz_lan_hd_config_request(42)
    start = ezviz_lan_sd_format_start_request(42, 0)
    progress = ezviz_lan_sd_format_progress_request(1001)
    close = ezviz_lan_sd_format_close_request(1001)

    assert HCNETSDK_FORMAT_DISK == "NET_DVR_FormatDisk"
    assert HCNETSDK_GET_FORMAT_PROGRESS == "NET_DVR_GetFormatProgress"
    assert HCNETSDK_CLOSE_FORMAT_HANDLE == "NET_DVR_CloseFormatHandle"
    assert hd_config.to_native_args_hint() == {
        "api": HCNETSDK_GET_DVR_CONFIG,
        "lUserID": 42,
        "dwCommand": 1054,
        "lChannel": -1,
        "structure": "NET_DVR_HDCFG",
        "lpOutBuffer": "<NET_DVR_HDCFG>",
        "dwOutBufferSize": "sizeof(NET_DVR_HDCFG)",
        "lpBytesReturned": "<bytes-returned>",
    }
    assert start == HcNetSdkFormatDiskRequest(login_id=42, disk_number=0)
    assert start.to_native_args_hint() == {
        "api": HCNETSDK_FORMAT_DISK,
        "lUserID": 42,
        "lDiskNumber": 0,
        "failureHandle": -1,
    }
    assert progress == HcNetSdkFormatProgressRequest(format_handle=1001)
    assert progress.to_native_args_hint() == {
        "api": HCNETSDK_GET_FORMAT_PROGRESS,
        "lFormatHandle": 1001,
        "pCurrentFormatDisk": "<IntByReference>",
        "pCurrentDiskPos": "<IntByReference>",
        "pFormatStatic": "<IntByReference>",
    }
    assert close == HcNetSdkCloseFormatHandleRequest(format_handle=1001)
    assert close.to_native_args_hint() == {
        "api": HCNETSDK_CLOSE_FORMAT_HANDLE,
        "lFormatHandle": 1001,
    }

    assert ezviz_lan_sd_format_progress_result(
        native_succeeded=True,
        current_disk=0,
        current_disk_position=27,
        status=0,
    ) == EzvizLanSdFormatProgress(
        code=0,
        current_disk=0,
        progress=27,
        status=0,
        done=False,
    )
    assert ezviz_lan_sd_format_progress_result(
        native_succeeded=True,
        current_disk=0,
        current_disk_position=91,
        status=1,
    ) == EzvizLanSdFormatProgress(
        code=0,
        current_disk=0,
        progress=100,
        status=1,
        done=True,
    )
    assert ezviz_lan_sd_format_progress_result(
        native_succeeded=True,
        status=7,
        last_error=0,
    ).code == -1
    assert ezviz_lan_sd_format_progress_result(
        native_succeeded=False,
        last_error=23,
    ).code == 23
    with pytest.raises(PyEzvizError, match="disk number"):
        ezviz_lan_sd_format_start_request(42, -1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="format handle"):
        ezviz_lan_sd_format_progress_request(-1).to_native_args_hint()


def test_hcnetsdk_alarm_request_shapes_match_jna_surface() -> None:
    legacy = hcnetsdk_setup_alarm_v30_request(42)
    modern = hcnetsdk_setup_alarm_v41_request(
        42,
        level=1,
        alarm_info_type=1,
        ret_alarm_type_v40=1,
        ret_dev_info_version=1,
        ret_vqd_alarm_type=0,
        face_alarm_detection=1,
        support=2,
        broken_net_http=0,
        task_no=7,
    )
    close = hcnetsdk_close_alarm_request(1001)

    assert HCNETSDK_SETUP_ALARM_CHAN_V30 == "NET_DVR_SetupAlarmChan_V30"
    assert HCNETSDK_SETUP_ALARM_CHAN_V41 == "NET_DVR_SetupAlarmChan_V41"
    assert HCNETSDK_CLOSE_ALARM_CHAN_V30 == "NET_DVR_CloseAlarmChan_V30"
    assert legacy == HcNetSdkSetupAlarmRequest(login_id=42)
    assert legacy.to_native_args_hint() == {
        "api": HCNETSDK_SETUP_ALARM_CHAN_V30,
        "lUserID": 42,
        "failureHandle": -1,
    }
    assert modern.to_native_args_hint() == {
        "api": HCNETSDK_SETUP_ALARM_CHAN_V41,
        "lUserID": 42,
        "lpSetupParam": {
            "structure": "NET_DVR_SETUPALARM_PARAM",
            "fieldOrder": HCNETSDK_SETUPALARM_PARAM_FIELD_ORDER,
            "dwSize": "sizeof(NET_DVR_SETUPALARM_PARAM)",
            "byLevel": 1,
            "byAlarmInfoType": 1,
            "byRetAlarmTypeV40": 1,
            "byRetDevInfoVersion": 1,
            "byRetVQDAlarmType": 0,
            "byFaceAlarmDetection": 1,
            "bySupport": 2,
            "byBrokenNetHttp": 0,
            "wTaskNo": 7,
            "byRes1Length": 6,
        },
        "failureHandle": -1,
    }
    assert close == HcNetSdkCloseAlarmRequest(alarm_handle=1001)
    assert close.to_native_args_hint() == {
        "api": HCNETSDK_CLOSE_ALARM_CHAN_V30,
        "lAlarmHandle": 1001,
    }
    with pytest.raises(PyEzvizError, match="successful login"):
        hcnetsdk_setup_alarm_v30_request(-1).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="unsigned word"):
        HcNetSdkSetupAlarmParam(task_no=65_536).to_native_dict()
    with pytest.raises(PyEzvizError, match="alarm handle"):
        hcnetsdk_close_alarm_request(-1).to_native_args_hint()


def test_hcnetsdk_set_sdk_local_cfg_shapes_match_jna_surface() -> None:
    generic = hcnetsdk_set_sdk_local_cfg_request(
        HcNetSdkLocalCfgType.MEM_POOL,
        structure="NET_DVR_LOCAL_MEM_POOL_CFG",
        field_updates={"dwAlarmMaxBlockNum": 32},
    )
    ability_parse = ezviz_hcnetsdk_local_ability_parse_request(enabled=True)
    ptz_without_recv = ezviz_hcnetsdk_local_ptz_without_recv_request(
        without_recv=False
    )

    assert HCNETSDK_SET_SDK_LOCAL_CFG == "NET_DVR_SetSDKLocalCfg"
    assert HcNetSdkLocalCfgType.TCP_PORT_BIND == 0
    assert HcNetSdkLocalCfgType.ABILITY_PARSE == 4
    assert HcNetSdkLocalCfgType.LOG == 15
    assert HcNetSdkLocalCfgType.PTZ == 18
    assert generic == HcNetSdkSetSdkLocalCfgRequest(
        cfg_type=HcNetSdkLocalCfgType.MEM_POOL,
        structure="NET_DVR_LOCAL_MEM_POOL_CFG",
        field_updates={"dwAlarmMaxBlockNum": 32},
    )
    assert generic.to_native_args_hint() == {
        "api": HCNETSDK_SET_SDK_LOCAL_CFG,
        "enumType": 2,
        "lpInBuff": "<NET_DVR_LOCAL_MEM_POOL_CFG>",
        "structure": "NET_DVR_LOCAL_MEM_POOL_CFG",
        "fieldUpdates": {"dwAlarmMaxBlockNum": 32},
    }
    assert ability_parse.to_native_args_hint() == {
        "api": HCNETSDK_SET_SDK_LOCAL_CFG,
        "enumType": 4,
        "lpInBuff": "<NET_DVR_LOCAL_ABILITY_PARSE_CFG>",
        "structure": "NET_DVR_LOCAL_ABILITY_PARSE_CFG",
        "fieldUpdates": {"byEnableAbilityParse": 1},
        "fieldOrder": HCNETSDK_LOCAL_ABILITY_PARSE_CFG_FIELD_ORDER,
    }
    assert ptz_without_recv.to_native_args_hint() == {
        "api": HCNETSDK_SET_SDK_LOCAL_CFG,
        "enumType": 18,
        "lpInBuff": "<NET_DVR_LOCAL_PTZ_CFG>",
        "structure": "NET_DVR_LOCAL_PTZ_CFG",
        "fieldUpdates": {"byWithoutRecv": 0},
        "fieldOrder": HCNETSDK_LOCAL_PTZ_CFG_FIELD_ORDER,
    }
    with pytest.raises(PyEzvizError, match="config type"):
        hcnetsdk_set_sdk_local_cfg_request(
            -1,
            structure="NET_DVR_LOCAL_MEM_POOL_CFG",
        ).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="one byte"):
        ezviz_hcnetsdk_local_ability_parse_request(enabled=300)


def test_ezviz_lan_user_password_and_video_effect_request_shapes() -> None:
    password_get = ezviz_lan_user_password_get_config_request(42)
    password_set = ezviz_lan_user_password_update_request(42, "newpass")
    video_get = ezviz_lan_video_effect_get_config_request(42)
    video_set = ezviz_lan_video_effect_update_request(
        42,
        brightness=1,
        contrast=2,
        saturation=3,
        sharpness=4,
    )

    assert password_get.to_native_args_hint()["dwCommand"] == 1006
    assert password_get.to_native_args_hint()["structure"] == "NET_DVR_USER_V30"
    assert password_set.to_native_args_hint()["dwCommand"] == 1007
    assert password_set.to_native_args_hint()["readBeforeWrite"] is True
    assert password_set.to_native_args_hint()["fieldUpdates"] == {
        "struUser[0].sPassword": "<password-bytes>",
        "struUser[0].sPasswordLength": 7,
        "struUser[0].sPasswordZeroFill": 16,
    }
    assert video_get.to_native_args_hint()["dwCommand"] == 1067
    assert video_get.to_native_args_hint()["lChannel"] == 1
    assert video_get.to_native_args_hint()["structure"] == "NET_DVR_CAMERAPARAMCFG"
    assert video_set.to_native_args_hint()["dwCommand"] == 1068
    assert video_set.to_native_args_hint()["fieldUpdates"] == {
        "struVideoEffect.byBrightnessLevel": 1,
        "struVideoEffect.byContrastLevel": 2,
        "struVideoEffect.bySaturationLevel": 3,
        "struVideoEffect.bySharpnessLevel": 4,
    }
    with pytest.raises(PyEzvizError, match="password"):
        ezviz_lan_user_password_update_request(42, "")
    with pytest.raises(PyEzvizError, match="password"):
        ezviz_lan_user_password_update_request(42, b"x" * 17)
    with pytest.raises(PyEzvizError, match="one byte"):
        ezviz_lan_video_effect_update_request(
            42,
            brightness=1,
            contrast=2,
            saturation=3,
            sharpness=256,
        )


def test_ezviz_lan_backlight_wdr_and_day_night_request_shapes() -> None:
    backlight_get = ezviz_lan_backlight_wdr_get_config_request(42)
    backlight_set = ezviz_lan_backlight_wdr_update_request(
        42,
        wdr_enabled=1,
        backlight_mode=2,
    )
    day_night_get = ezviz_lan_day_night_get_config_request(42)
    day_night_set = ezviz_lan_day_night_update_request(
        42,
        day_night_filter_type=1,
        begin_time=7,
        begin_time_min=30,
        begin_time_sec=15,
        end_time=18,
        end_time_min=45,
        end_time_sec=20,
        night_to_day_filter_level=4,
    )

    assert backlight_get.to_native_args_hint()["dwCommand"] == 1067
    assert backlight_get.to_native_args_hint()["lChannel"] == 1
    assert day_night_get.to_native_args_hint()["lChannel"] == 1
    assert day_night_get.to_native_args_hint()["structure"] == "NET_DVR_CAMERAPARAMCFG"
    assert backlight_set.to_native_args_hint()["fieldUpdates"] == {
        "struWdr.byWDREnabled": 1,
        "struBackLight.byBacklightMode": 2,
    }
    assert day_night_set.to_native_args_hint()["fieldUpdates"] == {
        "struDayNight.byDayNightFilterType": 1,
        "struDayNight.byBeginTime": 7,
        "struDayNight.byBeginTimeMin": 30,
        "struDayNight.byBeginTimeSec": 15,
        "struDayNight.byEndTime": 18,
        "struDayNight.byEndTimeMin": 45,
        "struDayNight.byEndTimeSec": 20,
        "struDayNight.byNightToDayFilterLevel": 4,
    }
    with pytest.raises(PyEzvizError, match="one byte"):
        ezviz_lan_backlight_wdr_update_request(
            42,
            wdr_enabled=256,
            backlight_mode=2,
        )
    with pytest.raises(PyEzvizError, match="one byte"):
        ezviz_lan_day_night_update_request(
            42,
            day_night_filter_type=1,
            begin_time=7,
            begin_time_min=30,
            begin_time_sec=15,
            end_time=18,
            end_time_min=45,
            end_time_sec=20,
            night_to_day_filter_level=300,
        )


def test_ezviz_lan_rn_ability_request_shapes_use_observed_buffers() -> None:
    rn_request = ezviz_lan_rn_device_ability_request(
        42,
        HcNetSdkAbility.IPC_FRONT_PARAMETER,
    )
    image_request = ezviz_lan_image_display_param_ability_request(42, 3)
    video_pic_request = ezviz_lan_video_pic_ability_request(42, 4)
    av_request = ezviz_lan_audio_video_compress_info_ability_request(42, 2)
    access_request = ezviz_lan_access_protocol_ability_request(42)
    record_request = ezviz_lan_record_ability_request(42)

    assert rn_request.output_buffer_size == HCNETSDK_DEVICE_ABILITY_RN_OUTPUT_BUFFER_SIZE
    assert rn_request.retry_output_buffer_size is None
    assert image_request.output_buffer_size == HCNETSDK_DEVICE_ABILITY_RN_OUTPUT_BUFFER_SIZE
    assert image_request.in_buffer_bytes == EXPECTED_IMAGE_DISPLAY_PARAM_ABILITY_XML
    assert video_pic_request.ability_type == 14
    assert video_pic_request.in_buffer_bytes == EXPECTED_VIDEO_PIC_ABILITY_XML
    assert av_request.ability_type == HcNetSdkAbility.DEVICE_ENCODE_ALL_V20
    assert av_request.in_buffer_bytes == EXPECTED_AUDIO_VIDEO_COMPRESS_INFO_XML
    assert access_request.in_buffer_bytes == EXPECTED_ACCESS_PROTOCOL_ABILITY_XML
    assert record_request.in_buffer_bytes.startswith(b"<RecordAbility")


def test_hcnetsdk_device_ability_request_matches_device_ability_request() -> None:
    in_buffer = ezviz_lan_ptz_ability_input(1)
    request = hcnetsdk_device_ability_request(
        42,
        HcNetSdkAbility.DEVICE_ABILITY_INFO,
        in_buffer=in_buffer,
    )
    hint = request.to_native_args_hint()

    assert HCNETSDK_GET_DEVICE_ABILITY == "NET_DVR_GetDeviceAbility"
    assert HCNETSDK_DEVICE_ABILITY_DEFAULT_OUTPUT_BUFFER_SIZE == 65_536
    assert HCNETSDK_DEVICE_ABILITY_RETRY_OUTPUT_BUFFER_SIZE == 524_288
    assert HCNETSDK_DEVICE_ABILITY_RN_OUTPUT_BUFFER_SIZE == 2_097_152
    assert HCNETSDK_DEVICE_ABILITY_BUFFER_TOO_SMALL_ERROR == 331_001
    assert request == HcNetSdkDeviceAbilityRequest(
        login_id=42,
        ability_type=HcNetSdkAbility.DEVICE_ABILITY_INFO,
        in_buffer=in_buffer,
    )
    assert request.in_buffer_bytes == in_buffer
    assert hint == {
        "api": HCNETSDK_GET_DEVICE_ABILITY,
        "lUserID": 42,
        "dwAbilityType": 17,
        "pInBuf": "<input-buffer>",
        "dwInLength": len(in_buffer),
        "pOutBuf": "<output-buffer>",
        "dwOutLength": HCNETSDK_DEVICE_ABILITY_DEFAULT_OUTPUT_BUFFER_SIZE,
        "retryOnError": HCNETSDK_DEVICE_ABILITY_BUFFER_TOO_SMALL_ERROR,
        "retryDwOutLength": HCNETSDK_DEVICE_ABILITY_RETRY_OUTPUT_BUFFER_SIZE,
    }
    assert request.to_native_args_hint(include_buffers=True)["pInBuf"] == in_buffer


def test_hcnetsdk_device_ability_xml_builders_match_apk_shapes() -> None:
    assert hcnetsdk_device_ability_xml("PTZAbility", channel=1) == (
        EXPECTED_PTZ_ABILITY_XML
    )
    assert ezviz_lan_ptz_ability_input(1) == EXPECTED_PTZ_ABILITY_XML
    assert ezviz_lan_audio_video_compress_info_input(2) == (
        EXPECTED_AUDIO_VIDEO_COMPRESS_INFO_XML
    )
    assert ezviz_lan_image_display_param_ability_input(3) == (
        EXPECTED_IMAGE_DISPLAY_PARAM_ABILITY_XML
    )
    assert ezviz_lan_video_pic_ability_input(4) == EXPECTED_VIDEO_PIC_ABILITY_XML
    assert ezviz_lan_access_protocol_ability_input() == (
        EXPECTED_ACCESS_PROTOCOL_ABILITY_XML
    )


def test_ezviz_lan_soft_hardware_ability_request_matches_helper() -> None:
    request = ezviz_lan_soft_hardware_ability_request(42)

    assert HcNetSdkAbility.DEVICE_SOFT_HARDWARE == 1
    assert HcNetSdkAbility.DEVICE_ENCODE_ALL_V20 == 8
    assert HcNetSdkAbility.DEVICE_VIDEOPIC == 14
    assert request.ability_type == HcNetSdkAbility.DEVICE_SOFT_HARDWARE
    assert request.in_buffer_bytes == DEVICE_ABILITY_EMPTY_BUFFER
    assert request.to_native_args_hint()["dwAbilityType"] == 1


def test_ezviz_lan_soft_hardware_ability_parses_device_ability_fields() -> None:
    ability = ezviz_lan_soft_hardware_ability(
        b"\x00<DeviceAbility>"
        b"<SoftwareCapability>"
        b"<MaxPreviewNum>4</MaxPreviewNum>"
        b"<PtzSupport>1</PtzSupport>"
        b"<isSupportLoginTiming>true</isSupportLoginTiming>"
        b"</SoftwareCapability>"
        b"<HardwareCapability>"
        b"<SDNum>1</SDNum>"
        b"<HardDiskNum>2</HardDiskNum>"
        b"</HardwareCapability>"
        b"</DeviceAbility>\x00"
    )

    assert ability.success is True
    assert ability.max_preview_num == 4
    assert ability.ptz_support == 1
    assert ability.ptz_supported is True
    assert ability.support_timing is True
    assert ability.sd_num == 1
    assert ability.hard_disk_num == 2


def test_ezviz_lan_soft_hardware_ability_uses_app_defaults() -> None:
    ability = ezviz_lan_soft_hardware_ability(
        "<DeviceAbility><SoftwareCapability>"
        "<MaxPreviewNum>bad</MaxPreviewNum>"
        "</SoftwareCapability></DeviceAbility>"
    )

    assert ability.success is False
    assert ability.has_software_capability is True
    assert ability.has_hardware_capability is False
    assert ability.max_preview_num == 0
    assert ability.support_timing is False


def test_ezviz_lan_playback_convert_ability_parses_record_ability() -> None:
    ability = ezviz_lan_playback_convert_ability(
        b"<RecordAbility><PlayConvert><VideoResolutionList>"
        b"<VideoResolutionEntry>"
        b"<Index>2</Index>"
        b"<Name>ignored</Name>"
        b"<Resolution><Min>1</Min><Max>99</Max></Resolution>"
        b"<VideoFrameRate>10,15,25</VideoFrameRate>"
        b"<VideoBitrate><Range>6,7,19</Range></VideoBitrate>"
        b"</VideoResolutionEntry>"
        b"<VideoResolutionEntry>"
        b"<Index>5</Index>"
        b"<VideoFrameRate>bad,30</VideoFrameRate>"
        b"<VideoBitrate><Range>10,,11</Range></VideoBitrate>"
        b"</VideoResolutionEntry>"
        b"</VideoResolutionList></PlayConvert></RecordAbility>"
    )

    assert ability.success is True
    assert len(ability.resolutions) == 2
    assert ability.resolutions[0].index == 2
    assert ability.resolutions[0].frame_rates == (10, 15, 25)
    assert ability.resolutions[0].bitrates == (6, 7, 19)
    assert ability.resolutions[1].frame_rates == (30,)
    assert ability.resolutions[1].bitrates == (10, 11)


def test_ezviz_lan_device_ability_parsers_reject_invalid_xml() -> None:
    with pytest.raises(PyEzvizError, match="soft/hardware"):
        ezviz_lan_soft_hardware_ability("<DeviceAbility>")
    with pytest.raises(PyEzvizError, match="playback"):
        ezviz_lan_playback_convert_ability("<RecordAbility>")


def test_ezviz_lan_ptz_ability_request_and_ipc_front_parameter_request() -> None:
    ptz_request = ezviz_lan_ptz_ability_request(42, 1)
    front_request = ezviz_lan_ipc_front_parameter_ability_request(42)

    assert ptz_request.ability_type == HcNetSdkAbility.DEVICE_ABILITY_INFO
    assert ptz_request.in_buffer_bytes == ezviz_lan_ptz_ability_input(1)
    assert front_request.ability_type == HcNetSdkAbility.IPC_FRONT_PARAMETER
    assert front_request.in_buffer_bytes == DEVICE_ABILITY_EMPTY_BUFFER
    assert front_request.to_native_args_hint()["dwInLength"] == 0


def test_ezviz_lan_ptz_ability_parses_handler_fields() -> None:
    ability = ezviz_lan_ptz_ability(
        b"\x00<PTZAbility>"
        b'<controlType opt="UP,DOWN,LEFT"/>'
        b'<ParkAction><actionType opt="preset,cruise"/></ParkAction>'
        b'<SchduleTask><actionType opt="task1,task2"/></SchduleTask>'
        b'<globalEnable opt="true"/>'
        b"<Mirror><Range>0,1,2</Range></Mirror>"
        b"</PTZAbility>\x00"
    )

    assert ability.control_types == "UP,DOWN,LEFT"
    assert ability.control_type_options == ("UP", "DOWN", "LEFT")
    assert ability.park_action_types == "preset,cruise"
    assert ability.schedule_task_types == "task1,task2"
    assert ability.privacy_mask_enable is True
    assert ability.mirror_range == "0,1,2"


def test_ezviz_lan_access_protocol_ability_parses_local_add_fields() -> None:
    ability = ezviz_lan_access_protocol_ability(
        b"\x00<AccessProtocolAbility version=\"2.0\">"
        b"<channelNO>1</channelNO>"
        b"<EzvizParam>"
        b'<enable opt="true"/>'
        b'<deviceStatus attri="readonly" opt="offline,online"/>'
        b'<allowRedirect opt="0,1"/>'
        b'<domainLen min="3" max="32"/>'
        b"</EzvizParam>"
        b"</AccessProtocolAbility>\x00"
    )

    assert ability == EzvizLanAccessProtocolAbility(
        channel_no="1",
        enable_options="true",
        device_status_options="offline,online",
        allow_redirect_options="0,1",
        domain_length_min=3,
        domain_length_max=32,
        has_ezviz_param=True,
    )
    assert ability.success is True
    assert ability.enable_option_list == ("true",)
    assert ability.device_status_option_list == ("offline", "online")
    assert ability.allow_redirect_option_list == ("0", "1")


def test_ezviz_lan_video_pic_ability_parses_safe_osd_and_grid_fields() -> None:
    ability = ezviz_lan_video_pic_ability(
        b"<VideoPicAbility version=\"2.0\">"
        b"<channelNO>1</channelNO>"
        b"<OSD>"
        b"<ChannelName><enabled>true</enabled></ChannelName>"
        b"<Week><enabled>false</enabled></Week>"
        b'<OSDType opt="xxxx-xx-xxYMD,xx-xx-xxxxMDY"/>'
        b'<OSDAttrib opt="1,2,3,4"/>'
        b'<OSDHourType opt="24Hour,12Hour"/>'
        b"</OSD>"
        b"<MotionDetection>"
        b'<regionType opt="grid,polygon"/>'
        b"<Grid><VideoFormatP>"
        b"<rowGranularity>18</rowGranularity>"
        b"<columnGranularity>22</columnGranularity>"
        b"</VideoFormatP></Grid>"
        b"</MotionDetection>"
        b"</VideoPicAbility>"
    )

    assert ability == EzvizLanVideoPicAbility(
        channel_no="1",
        channel_name_enabled=True,
        week_enabled=False,
        osd_type_options="xxxx-xx-xxYMD,xx-xx-xxxxMDY",
        osd_attribute_options="1,2,3,4",
        osd_hour_type_options="24Hour,12Hour",
        motion_region_type_options="grid,polygon",
        motion_grid_row_granularity=18,
        motion_grid_column_granularity=22,
    )
    assert ability.osd_type_option_list == (
        "xxxx-xx-xxYMD",
        "xx-xx-xxxxMDY",
    )
    assert ability.osd_attribute_option_list == ("1", "2", "3", "4")
    assert ability.osd_hour_type_option_list == ("24Hour", "12Hour")
    assert ability.motion_region_type_option_list == ("grid", "polygon")


def test_ezviz_lan_ipc_front_parameter_ability_parses_camera_para_ranges() -> None:
    ability = ezviz_lan_ipc_front_parameter_ability(
        b"<CAMERAPARA version=\"1.0\">"
        b"<PowerLineFrequencyMode><Range>0,1</Range></PowerLineFrequencyMode>"
        b"<WhiteBalance><WhiteBalanceMode><Range>1,3</Range>"
        b"</WhiteBalanceMode></WhiteBalance>"
        b"<Exposure><ExposureMode><Range>1</Range></ExposureMode>"
        b"<ExposureSet><Range>4,5,6,7</Range></ExposureSet>"
        b"<exposureUSERSET><Min>1</Min><Max>40000</Max></exposureUSERSET>"
        b"</Exposure>"
        b"<GainLevel><Min>0</Min><Max>100</Max><Default>100</Default></GainLevel>"
        b"<BrightnessLevel><Min>0</Min><Max>100</Max><Default>50</Default>"
        b"</BrightnessLevel>"
        b"<ContrastLevel><Min>0</Min><Max>100</Max><Default>50</Default>"
        b"</ContrastLevel>"
        b"<SharpnessLevel><Min>0</Min><Max>100</Max><Default>50</Default>"
        b"</SharpnessLevel>"
        b"<SaturationLevel><Min>0</Min><Max>100</Max><Default>50</Default>"
        b"</SaturationLevel>"
        b"<DayNightFilter><DayNightFilterType><Range>0,1,2,3</Range>"
        b"</DayNightFilterType><SwitchSchedule>"
        b"<SwitchScheduleEnabled><Range>0,1</Range></SwitchScheduleEnabled>"
        b"<DayToNightFilterLevel><Range>0,1,2,3</Range></DayToNightFilterLevel>"
        b"<NightToDayFilterLevel><Range>4,5,6,7</Range>"
        b"</NightToDayFilterLevel>"
        b"<DayNightFilterTime><Min>0</Min><Max>120</Max></DayNightFilterTime>"
        b"</SwitchSchedule></DayNightFilter>"
        b"<Backlight><BacklightMode><Range>0,1,2,3,4,5</Range></BacklightMode>"
        b"</Backlight>"
        b"<Mirror><Range>0,1,2,3</Range></Mirror>"
        b"<DigitalNoiseReduction>"
        b"<DigitalNoiseReductionEnable><Range>0,1,2</Range>"
        b"</DigitalNoiseReductionEnable>"
        b"<DigitalNoiseReductionLevel><Min>0</Min><Max>100</Max>"
        b"</DigitalNoiseReductionLevel>"
        b"<DigitalNoiseSpectralLevel><Min>0</Min><Max>80</Max>"
        b"</DigitalNoiseSpectralLevel>"
        b"<DigitalNoiseTemporalLevel><Min>10</Min><Max>90</Max>"
        b"</DigitalNoiseTemporalLevel>"
        b"</DigitalNoiseReduction>"
        b"</CAMERAPARA>"
    )

    assert ability == EzvizLanIpcFrontParameterAbility(
        has_camera_para=True,
        power_line_frequency_mode_range="0,1",
        white_balance_mode_range="1,3",
        exposure_mode_range="1",
        exposure_set_range="4,5,6,7",
        exposure_user_set=EzvizLanIpcFrontParameterRange(minimum=1, maximum=40000),
        gain_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100, default=100
        ),
        brightness_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100, default=50
        ),
        contrast_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100, default=50
        ),
        sharpness_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100, default=50
        ),
        saturation_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100, default=50
        ),
        day_night_filter_type_range="0,1,2,3",
        switch_schedule_enabled_range="0,1",
        day_to_night_filter_level_range="0,1,2,3",
        night_to_day_filter_level_range="4,5,6,7",
        day_night_filter_time=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=120
        ),
        backlight_mode_range="0,1,2,3,4,5",
        mirror_range="0,1,2,3",
        digital_noise_reduction_enable_range="0,1,2",
        digital_noise_reduction_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=100
        ),
        digital_noise_spectral_level=EzvizLanIpcFrontParameterRange(
            minimum=0, maximum=80
        ),
        digital_noise_temporal_level=EzvizLanIpcFrontParameterRange(
            minimum=10, maximum=90
        ),
    )
    assert ability.success is True
    assert ability.brightness_level.supported is True
    assert ability.mirror_options == ("0", "1", "2", "3")
    assert ability.backlight_mode_options == ("0", "1", "2", "3", "4", "5")
    assert ability.day_night_filter_type_options == ("0", "1", "2", "3")


def test_ezviz_lan_ipc_front_parameter_ability_parses_channel_entry() -> None:
    ability = ezviz_lan_ipc_front_parameter_ability(
        b"<CAMERAPARA version=\"1.0\"><ChannelList><ChannelEntry>"
        b"<PowerLineFrequencyMode><Range>0,1</Range></PowerLineFrequencyMode>"
        b"<BrightnessLevel><Min>1</Min><Max>99</Max><Default>50</Default>"
        b"</BrightnessLevel>"
        b"<Mirror><Range>0,1,2,3</Range></Mirror>"
        b"<Backlight><BacklightMode><Range>0,1</Range></BacklightMode>"
        b"</Backlight>"
        b"</ChannelEntry></ChannelList></CAMERAPARA>"
    )

    assert ability.success is True
    assert ability.power_line_frequency_mode_range == "0,1"
    assert ability.brightness_level == EzvizLanIpcFrontParameterRange(
        minimum=1,
        maximum=99,
        default=50,
    )
    assert ability.mirror_options == ("0", "1", "2", "3")
    assert ability.backlight_mode_options == ("0", "1")


def test_ezviz_lan_audio_video_compress_info_parses_stream_fields() -> None:
    ability = ezviz_lan_audio_video_compress_info(
        b"<AudioVideoCompressInfo version=\"2.0\">"
        b"<VideoCompressInfo><ChannelList><ChannelEntry>"
        b"<ChannelNumber>1</ChannelNumber>"
        b"<MainChannel>"
        b"<VideoEncodeType><Range>H.264,H.265</Range></VideoEncodeType>"
        b"<VideoEncodeEfficiency><Range>basic,smart</Range></VideoEncodeEfficiency>"
        b"<IntervalBPFrame><Range>1,50</Range></IntervalBPFrame>"
        b"<EFrame>1</EFrame>"
        b"<VideoResolutionList>"
        b"<VideoResolutionEntry>"
        b"<Index>2</Index><Name>ignored</Name>"
        b"<VideoFrameRate>10,15,25</VideoFrameRate>"
        b"<VideoBitrate><Min>128</Min><Max>2048</Max></VideoBitrate>"
        b"</VideoResolutionEntry>"
        b"<VideoResolutionEntry>"
        b"<Index>5</Index>"
        b"<VideoFrameRate>25,30</VideoFrameRate>"
        b"<VideoBitrate><Min>256</Min><Max>4096</Max></VideoBitrate>"
        b"</VideoResolutionEntry>"
        b"</VideoResolutionList>"
        b"</MainChannel>"
        b"<SubChannelList><SubChannelEntry>"
        b"<index>1</index>"
        b"<VideoEncodeType><Range>H.264</Range></VideoEncodeType>"
        b"<VideoResolutionList><VideoResolutionEntry>"
        b"<Index>9</Index><VideoFrameRate>10,bad,15</VideoFrameRate>"
        b"<VideoBitrate><Min>64</Min><Max>512</Max></VideoBitrate>"
        b"</VideoResolutionEntry></VideoResolutionList>"
        b"</SubChannelEntry></SubChannelList>"
        b"</ChannelEntry></ChannelList></VideoCompressInfo>"
        b"<AudioCompressInfo>"
        b"<Audio><ChannelList><ChannelEntry>"
        b"<ChannelNumber>1</ChannelNumber>"
        b"<MainAudioEncodeType><Range>G.711,G.722</Range></MainAudioEncodeType>"
        b"<SubAudioEncodeType><Range>G.711</Range></SubAudioEncodeType>"
        b"<AudioInType><Range>mic,line</Range></AudioInType>"
        b"<AudioInVolume><Min>0</Min><Max>100</Max></AudioInVolume>"
        b"</ChannelEntry></ChannelList></Audio>"
        b"<VoiceTalk><ChannelList><ChannelEntry>"
        b"<ChannelNumber>1</ChannelNumber>"
        b"<VoiceTalkEncodeType><Range>G.711</Range></VoiceTalkEncodeType>"
        b"<VoiceTalkInType><Range>mic</Range></VoiceTalkInType>"
        b"</ChannelEntry></ChannelList></VoiceTalk>"
        b"</AudioCompressInfo>"
        b"</AudioVideoCompressInfo>"
    )

    assert ability.success is True
    assert ability.supports_sub_stream is True
    assert ability.has_video_compress_info is True
    assert ability.has_audio_compress_info is True
    assert len(ability.video_channels) == 1
    video_channel = ability.video_channels[0]
    assert video_channel.channel_number == 1
    assert video_channel.supports_sub_stream is True
    assert video_channel.main_stream is not None
    assert video_channel.main_stream.index is None
    assert video_channel.main_stream.video_encode_type_range == "H.264,H.265"
    assert video_channel.main_stream.video_encode_efficiency_range == "basic,smart"
    assert video_channel.main_stream.interval_bp_frame_range == "1,50"
    assert video_channel.main_stream.e_frame == 1
    assert video_channel.main_stream.resolution_indexes == (2, 5)
    assert video_channel.main_stream.resolution_count == 2
    assert video_channel.main_stream.frame_rates == (10, 15, 25, 30)
    assert video_channel.main_stream.bitrate_min == 128
    assert video_channel.main_stream.bitrate_max == 4096
    assert len(video_channel.sub_streams) == 1
    assert video_channel.sub_streams[0].index == 1
    assert video_channel.sub_streams[0].video_encode_type_range == "H.264"
    assert video_channel.sub_streams[0].resolution_indexes == (9,)
    assert video_channel.sub_streams[0].frame_rates == (10, 15)
    assert video_channel.sub_streams[0].bitrate_min == 64
    assert video_channel.sub_streams[0].bitrate_max == 512
    assert len(ability.audio_channels) == 1
    assert ability.audio_channels[0].channel_number == 1
    assert ability.audio_channels[0].main_audio_encode_type_range == "G.711,G.722"
    assert ability.audio_channels[0].sub_audio_encode_type_range == "G.711"
    assert ability.audio_channels[0].audio_in_type_range == "mic,line"
    assert ability.audio_channels[0].audio_in_volume_min == 0
    assert ability.audio_channels[0].audio_in_volume_max == 100
    assert len(ability.voice_talk_channels) == 1
    assert ability.voice_talk_channels[0].channel_number == 1
    assert ability.voice_talk_channels[0].voice_talk_encode_type_range == "G.711"
    assert ability.voice_talk_channels[0].voice_talk_in_type_range == "mic"


def test_ezviz_lan_audio_video_compress_info_collects_v20_frame_rates() -> None:
    ability = ezviz_lan_audio_video_compress_info(
        b"<AudioVideoCompressInfo version=\"2.0\">"
        b"<VideoCompressInfo><ChannelList><ChannelEntry>"
        b"<ChannelNumber>1</ChannelNumber><MainChannel>"
        b"<VideoFrameRateN>12,25</VideoFrameRateN>"
        b"<VideoFrameRate50>50</VideoFrameRate50>"
        b"<VideoFrameRate60>60,bad</VideoFrameRate60>"
        b"<VideoResolutionList><VideoResolutionEntry>"
        b"<Index>1</Index>"
        b"<VideoFrameRate100>100</VideoFrameRate100>"
        b"<VideoFrameRate120>120,25</VideoFrameRate120>"
        b"</VideoResolutionEntry></VideoResolutionList>"
        b"</MainChannel></ChannelEntry></ChannelList></VideoCompressInfo>"
        b"</AudioVideoCompressInfo>"
    )

    assert ability.success is True
    assert ability.video_channels[0].main_stream is not None
    assert ability.video_channels[0].main_stream.frame_rates == (
        12,
        25,
        50,
        60,
        100,
        120,
    )


def test_ezviz_lan_audio_video_compress_info_uses_safe_defaults() -> None:
    ability = ezviz_lan_audio_video_compress_info(
        b"<AudioVideoCompressInfo><VideoCompressInfo><ChannelList>"
        b"<ChannelEntry><ChannelNumber>bad</ChannelNumber><MainChannel>"
        b"<VideoResolutionList><VideoResolutionEntry>"
        b"<Index>bad</Index><VideoFrameRate>bad,20</VideoFrameRate>"
        b"<VideoBitrate><Min>bad</Min><Max>300</Max></VideoBitrate>"
        b"</VideoResolutionEntry></VideoResolutionList>"
        b"</MainChannel></ChannelEntry></ChannelList></VideoCompressInfo>"
        b"</AudioVideoCompressInfo>"
    )

    assert ability.success is True
    assert ability.has_video_compress_info is True
    assert ability.has_audio_compress_info is False
    assert ability.video_channels[0].channel_number == 0
    assert ability.video_channels[0].main_stream is not None
    assert ability.video_channels[0].main_stream.resolution_indexes == (0,)
    assert ability.video_channels[0].main_stream.frame_rates == (20,)
    assert ability.video_channels[0].main_stream.bitrate_min == 0
    assert ability.video_channels[0].main_stream.bitrate_max == 300
    assert ability.audio_channels == ()
    assert ability.voice_talk_channels == ()


def test_ezviz_lan_ptz_ability_rejects_invalid_xml() -> None:
    with pytest.raises(PyEzvizError, match="XML"):
        ezviz_lan_ptz_ability("<PTZAbility>")
    with pytest.raises(PyEzvizError, match="access-protocol"):
        ezviz_lan_access_protocol_ability("<AccessProtocolAbility>")
    with pytest.raises(PyEzvizError, match="video-picture"):
        ezviz_lan_video_pic_ability("<VideoPicAbility>")
    with pytest.raises(PyEzvizError, match="front-parameter"):
        ezviz_lan_ipc_front_parameter_ability("<CAMERAPARA>")
    with pytest.raises(PyEzvizError, match="audio/video"):
        ezviz_lan_audio_video_compress_info("<AudioVideoCompressInfo>")
    with pytest.raises(PyEzvizError, match="XML name"):
        hcnetsdk_device_ability_xml("Bad Root")
    with pytest.raises(PyEzvizError, match="retry buffer"):
        HcNetSdkDeviceAbilityRequest(
            login_id=42,
            ability_type=17,
            output_buffer_size=10,
            retry_output_buffer_size=1,
        ).to_native_args_hint()


def test_ezviz_ptz_command_mappings_match_player_constants() -> None:
    assert EZVIZ_LAN_PTZ_SPEED_DEFAULT == 5
    assert EZVIZ_LAN_PTZ_ACTION_START == 10
    assert EZVIZ_LAN_PTZ_ACTION_STOP == 11
    assert EZVIZ_LAN_PTZ_ACTION_RESET == 101
    assert EZVIZ_LAN_PTZ_COMMAND_MAP == {
        0: 21,
        1: 22,
        2: 23,
        3: 24,
        5: 11,
        6: 12,
        7: 8,
        8: 9,
        9: 39,
        10: 0,
        11: 1,
    }
    assert {7, 8, 9} == EZVIZ_LAN_PTZ_PRESET_COMMANDS
    assert EZVIZ_CAS_PTZ_COMMAND_MAP[EzvizPtzCommand.UP] == "UP"
    assert ezviz_cas_ptz_command(EzvizPtzCommand.DOWN_RIGHT) == "DOWNRIGHT"
    assert ezviz_cas_ptz_command(EzvizPtzCommand.FLIP) == ""
    assert ezviz_lan_ptz_native_command(EzvizPtzCommand.UP) == (
        HcNetSdkPtzCommand.TILT_UP
    )
    assert ezviz_lan_ptz_native_command(EzvizPtzCommand.ZOOM_OUT) == (
        HcNetSdkPtzCommand.ZOOM_OUT
    )
    assert ezviz_lan_ptz_native_command(EzvizPtzCommand.ACTION_START) == 0
    assert ezviz_lan_ptz_native_command(EzvizPtzCommand.ACTION_STOP) == 1


def test_ezviz_lan_ptz_control_request_matches_ptz_control_lan() -> None:
    request = ezviz_lan_ptz_control_request(
        42,
        1,
        EzvizPtzCommand.LEFT,
        action=EzvizPtzCommand.ACTION_STOP,
        speed=3,
    )

    assert request == HcNetSdkPtzControlRequest(
        login_id=42,
        channel=1,
        command=HcNetSdkPtzCommand.PAN_LEFT,
        stop=1,
        speed=3,
    )
    assert request.to_native_args_hint() == {
        "api": HCNETSDK_PTZ_CONTROL_WITH_SPEED_OTHER,
        "lUserID": 42,
        "lChannel": 1,
        "dwPTZCommand": 23,
        "dwStop": 1,
        "dwSpeed": 3,
    }
    assert ezviz_lan_ptz_request(
        42,
        1,
        EzvizPtzCommand.RIGHT,
        action=EzvizPtzCommand.ACTION_START,
    ).to_native_args_hint() == {
        "api": HCNETSDK_PTZ_CONTROL_WITH_SPEED_OTHER,
        "lUserID": 42,
        "lChannel": 1,
        "dwPTZCommand": 24,
        "dwStop": 0,
        "dwSpeed": EZVIZ_LAN_PTZ_SPEED_DEFAULT,
    }


def test_ezviz_lan_ptz_preset_request_matches_ptz_control_lan_branch() -> None:
    request = ezviz_lan_ptz_preset_request(
        42,
        1,
        EzvizPtzCommand.GOTO_PRESET,
        preset_index=0,
    )

    assert ezviz_lan_ptz_is_preset_command(EzvizPtzCommand.GOTO_PRESET) is True
    assert ezviz_lan_ptz_is_preset_command(EzvizPtzCommand.UP) is False
    assert request == HcNetSdkPtzPresetRequest(
        login_id=42,
        channel=1,
        command=HcNetSdkPtzPresetCommand.GOTO_PRESET,
        preset_index=0,
    )
    assert request.to_native_args_hint() == {
        "api": HCNETSDK_PTZ_PRESET_OTHER,
        "lUserID": 42,
        "lChannel": 1,
        "dwPTZPresetCmd": 39,
        "dwPresetIndex": 0,
    }
    assert ezviz_lan_ptz_request(
        42,
        1,
        EzvizPtzCommand.SET_PRESET,
    ).to_native_args_hint() == {
        "api": HCNETSDK_PTZ_PRESET_OTHER,
        "lUserID": 42,
        "lChannel": 1,
        "dwPTZPresetCmd": 8,
        "dwPresetIndex": 0,
    }


def test_ezviz_lan_ptz_rejects_unsupported_or_invalid_values() -> None:
    with pytest.raises(PyEzvizError, match="Unsupported"):
        ezviz_lan_ptz_native_command(EzvizPtzCommand.DOWN_RIGHT)
    with pytest.raises(PyEzvizError, match="preset"):
        ezviz_lan_ptz_control_request(42, 1, EzvizPtzCommand.SET_PRESET)
    with pytest.raises(PyEzvizError, match="not a preset"):
        ezviz_lan_ptz_preset_request(42, 1, EzvizPtzCommand.UP)
    with pytest.raises(PyEzvizError, match="stop flag"):
        HcNetSdkPtzControlRequest(42, 1, 21, 2).to_native_args_hint()
    with pytest.raises(PyEzvizError, match="preset index"):
        HcNetSdkPtzPresetRequest(42, 1, 39, -1).to_native_args_hint()


# PTZ command-port body tails for channel 1, speed 4. Left and right match the
# frames NET_DVR_PTZControlWithSpeed_Other sent to a CS-C6N-R101-1G2WF; up and
# down use the same layout and were checked by the camera moving. Stop is
# -(command + 1).
PTZ_COMMAND_PORT_OBSERVED_TAILS = [
    (EzvizPtzCommand.UP, EzvizPtzCommand.ACTION_START, "000000010000001500000004"),
    (EzvizPtzCommand.UP, EzvizPtzCommand.ACTION_STOP, "00000001ffffffea00000004"),
    (EzvizPtzCommand.DOWN, EzvizPtzCommand.ACTION_START, "000000010000001600000004"),
    (EzvizPtzCommand.DOWN, EzvizPtzCommand.ACTION_STOP, "00000001ffffffe900000004"),
    (EzvizPtzCommand.LEFT, EzvizPtzCommand.ACTION_START, "000000010000001700000004"),
    (EzvizPtzCommand.LEFT, EzvizPtzCommand.ACTION_STOP, "00000001ffffffe800000004"),
    (EzvizPtzCommand.RIGHT, EzvizPtzCommand.ACTION_START, "000000010000001800000004"),
    (EzvizPtzCommand.RIGHT, EzvizPtzCommand.ACTION_STOP, "00000001ffffffe700000004"),
]
PTZ_COMMAND_PORT_ACK = bytes.fromhex("00000010000000010000000100000000")


@pytest.mark.parametrize(("command", "action", "tail"), PTZ_COMMAND_PORT_OBSERVED_TAILS)
def test_hcnetsdk_ptz_control_command_port_template_matches_observed_tail(
    command: int, action: int, tail: str
) -> None:
    request = ezviz_lan_ptz_control_request(42, 1, command, action=action, speed=4)
    template = hcnetsdk_ptz_control_command_port_template(request)

    assert HCNETSDK_COMMAND_PORT_PTZ_CONTROL_COMMAND_ID == 0x00030203
    assert hcnetsdk_ptz_control_command_port_body_tail(request) == bytes.fromhex(tail)
    assert template.command_id == HCNETSDK_COMMAND_PORT_PTZ_CONTROL_COMMAND_ID
    assert template.body_tail == bytes.fromhex(tail)
    assert template.addend is None
    assert template.addend_delta is None
    assert template.name == HCNETSDK_PTZ_CONTROL_WITH_SPEED_OTHER


def test_hcnetsdk_ptz_control_command_port_rejects_invalid_values() -> None:
    with pytest.raises(PyEzvizError, match="stop flag"):
        hcnetsdk_ptz_control_command_port_body_tail(HcNetSdkPtzControlRequest(0, 1, 23, 2))
    with pytest.raises(PyEzvizError, match="command must be non-negative"):
        hcnetsdk_ptz_control_command_port_body_tail(HcNetSdkPtzControlRequest(0, 1, -24, 0))
    with pytest.raises(PyEzvizError, match="speed must be non-negative"):
        hcnetsdk_ptz_control_command_port_body_tail(
            HcNetSdkPtzControlRequest(0, 1, 23, 0, speed=-1)
        )
    with pytest.raises(PyEzvizError, match="out of range"):
        hcnetsdk_ptz_control_command_port_body_tail(
            HcNetSdkPtzControlRequest(0, 1, 23, 0, speed=2**32)
        )
    with pytest.raises(PyEzvizError, match="out of range"):
        hcnetsdk_ptz_control_command_port_body_tail(HcNetSdkPtzControlRequest(0, 1, 2**31, 1))


def test_hcnetsdk_pure_python_client_ptz_control_sends_start_then_stop() -> None:
    rsa_key = RSA.generate(1024)
    challenge = b"0123456789abcdef0123456789abcdef"
    seed = b"s" * 64

    def login_socket() -> _FakeSocket:
        return _FakeSocket(
            [
                build_hcnetsdk_tcp_frame(
                    PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + seed
                ),
                build_hcnetsdk_tcp_frame(
                    HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00",
                    field_4=0x10A24BF1,
                ),
            ]
        )

    controls = [_FakeSocket([PTZ_COMMAND_PORT_ACK]), _FakeSocket([PTZ_COMMAND_PORT_ACK])]
    sockets = [login_socket(), controls[0], login_socket(), controls[1]]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        assert timeout == HCNETSDK_COMMAND_PORT_TEST_TIMEOUT
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        timeout=HCNETSDK_COMMAND_PORT_TEST_TIMEOUT,
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )

    responses = [
        client.ptz_control(EzvizPtzCommand.RIGHT, speed=4),
        client.ptz_control(EzvizPtzCommand.RIGHT, action=EzvizPtzCommand.ACTION_STOP, speed=4),
    ]

    assert sockets == []
    for response, control, tail in zip(
        responses,
        controls,
        ("000000010000001800000004", "00000001ffffffe700000004"),
        strict=True,
    ):
        sent = parse_hcnetsdk_tcp_frame(control.sent[0])
        assert len(control.sent) == 1
        assert control.closed is True
        assert sent.header.total_length == 44
        assert sent.header.field_4 == 0x63000000
        assert sent.header.field_12 == HCNETSDK_COMMAND_PORT_PTZ_CONTROL_COMMAND_ID
        assert sent.body == (
            bytes([56, 2, 0, 192])
            + HCNETSDK_COMMAND_PORT_TEST_SESSION_ID
            + b"\x00" * 8
            + bytes.fromhex(tail)
        )
        assert response.response.to_bytes() == PTZ_COMMAND_PORT_ACK


def test_ezviz_lan_settings_error_code_matches_presenter_offset() -> None:
    assert HCNETSDK_EZVIZ_SETTINGS_ERROR_BASE == 0x50910
    assert ezviz_lan_settings_error_code(1) == 0x50911
    assert ezviz_lan_settings_error_code(1100) == 0x50D5C


def test_ezviz_lan_settings_error_clears_password_for_account_errors() -> None:
    assert (
        ezviz_lan_settings_error_clears_password(
            HCNETSDK_EZVIZ_SETTINGS_ACCOUNT_PASSWORD_ERROR
        )
        is True
    )
    assert (
        ezviz_lan_settings_error_clears_password(
            HCNETSDK_EZVIZ_SETTINGS_ACCOUNT_PASSWORD_LOCKED_ERROR
        )
        is True
    )
    assert ezviz_lan_settings_error_clears_password(0x50912) is False


def test_ezviz_lan_settings_login_succeeded_accepts_zero_login_id() -> None:
    assert ezviz_lan_settings_login_succeeded(0) is True
    assert ezviz_lan_settings_login_succeeded(42) is True
    assert ezviz_lan_settings_login_succeeded(-1) is False


def test_ezviz_lan_play_device_login_models_player_owned_login() -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123",
        host="192.0.2.10",
        command_port=8000,
        stream_port=9020,
    )

    login = ezviz_lan_play_device_login(endpoint)

    assert login.api == EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE
    assert login.facade_api == EZVIZ_PLAY_DATA_INFO_LOGIN_PLAY_DEVICE
    assert login.check_last_login_status is False
    assert login.to_device_param_hint() == {
        "serial": "CAM123",
        "deviceLocalIp": "192.0.2.10",
        "localCmdPort": 8000,
        "localStreamPort": 9020,
    }
    assert ezviz_lan_play_device_login_succeeded(0) is True
    assert ezviz_lan_play_device_login_succeeded(-1) is False


def test_hcnetsdk_real_data_payload_classification() -> None:
    assert classify_hcnetsdk_real_data_payload(b"\x00\x00\x01\xbaabc") == "mpeg_ps"
    assert classify_hcnetsdk_real_data_payload(b"\x00\x00\x01\xe0abc") == "mpeg_ps_start"
    assert classify_hcnetsdk_real_data_payload(b"Gabc") == "mpeg_ts"
    assert classify_hcnetsdk_real_data_payload(b"HKMIabc") == "hik_hkmi"
    assert classify_hcnetsdk_real_data_payload(b"@@@@abc") == "hik_private"
    assert classify_hcnetsdk_real_data_payload(b"") == "empty"
    assert classify_hcnetsdk_real_data_payload(b"abc") == "unknown"


def test_hcnetsdk_real_data_media_type_detection() -> None:
    assert hcnetsdk_real_data_type_is_media(HcNetSdkRealDataType.STREAM_DATA) is True
    assert hcnetsdk_real_data_type_is_media(HcNetSdkRealDataType.SYSTEM_HEADER) is False


def test_hcnetsdk_real_play_request_matches_v30_client_info_shape() -> None:
    request = hcnetsdk_real_play_request(
        7,
        channel_number=2,
        link_mode=1,
        blocked=True,
        multicast_ip="239.0.0.1",
    )

    assert request.api == HCNETSDK_REALPLAY_V30
    assert request.callback_api == HCNETSDK_REALDATA_CALLBACK_V30
    assert request.client_info.to_native_dict() == {
        "lChannel": 2,
        "lLinkMode": 1,
        "sMultiCastIP": "239.0.0.1",
    }
    assert request.to_native_args_hint() == {
        "api": HCNETSDK_REALPLAY_V30,
        "login_id": 7,
        "client_info": {
            "lChannel": 2,
            "lLinkMode": 1,
            "sMultiCastIP": "239.0.0.1",
        },
        "callback": HCNETSDK_REALDATA_CALLBACK_V30,
        "blocked": 1,
    }


def test_hcnetsdk_real_play_request_rejects_failed_login() -> None:
    request = hcnetsdk_real_play_request(-1)

    with pytest.raises(PyEzvizError, match="successful login id"):
        request.to_native_args_hint()


def test_hcnetsdk_client_info_rejects_negative_channel() -> None:
    with pytest.raises(PyEzvizError, match="channel"):
        HcNetSdkClientInfo(channel=-1).to_native_dict()


def test_iter_hcnetsdk_real_data_mpegps_filters_callback_packets() -> None:
    packets = [
        HcNetSdkRealDataPacket(1, HcNetSdkRealDataType.SYSTEM_HEADER, b"syshead"),
        HcNetSdkRealDataPacket(1, HcNetSdkRealDataType.STREAM_DATA, b"\x00\x00\x01\xbaabc"),
        HcNetSdkRealDataPacket(1, HcNetSdkRealDataType.AUDIO_STREAM_DATA, b"opaque"),
        HcNetSdkRealDataPacket(1, 999, b"\x00\x00\x01\xbadef"),
    ]

    assert list(iter_hcnetsdk_real_data_mpegps(packets)) == [b"\x00\x00\x01\xbaabc"]


def test_ezviz_lan_settings_channel_number_matches_activity_handoff() -> None:
    assert (
        ezviz_lan_settings_channel_number(
            analog_channel_count=1,
            digital_channel_count=0,
            analog_start_channel=1,
            digital_start_channel=33,
        )
        == 1
    )
    assert (
        ezviz_lan_settings_channel_number(
            analog_channel_count=0,
            digital_channel_count=1,
            analog_start_channel=1,
            digital_start_channel=33,
        )
        == 33
    )


@pytest.mark.parametrize(
    ("analog_channel_count", "digital_channel_count"),
    (
        (0, 0),
        (1, 1),
    ),
)
def test_ezviz_lan_settings_channel_number_rejects_non_single_preview(
    analog_channel_count: int, digital_channel_count: int
) -> None:
    with pytest.raises(PyEzvizError, match="one channel"):
        ezviz_lan_settings_channel_number(
            analog_channel_count=analog_channel_count,
            digital_channel_count=digital_channel_count,
            analog_start_channel=1,
            digital_start_channel=33,
        )


def test_ezviz_lan_playback_intent_matches_preview_back_navigation() -> None:
    intent = ezviz_lan_playback_intent(
        " CS-CV310-A0-1B2WFR0120200927CCRRTEST123456 ",
        channel_number=1,
        netsdk_login_id=0,
        ssid=None,
    )

    assert intent.to_extra_dict() == {
        EZVIZ_PLAYER_EXTRA_DEVICE_ID: "CS-CV310-A0-1B2WFR0120200927CCRRTEST123456",
        EZVIZ_PLAYER_EXTRA_CHANNEL_NO: 1,
        EZVIZ_PLAYER_EXTRA_LAN_FLAG: EZVIZ_PLAYER_LAN_FLAG_HCNETSDK,
        EZVIZ_PLAYER_EXTRA_LAN_USERID: -1,
        EZVIZ_PLAYER_EXTRA_WIFI_SSID: "",
    }


def test_ezviz_lan_playback_intent_can_forward_explicit_lan_user_id() -> None:
    intent = ezviz_lan_playback_intent(
        "CAM123",
        channel_number=1,
        netsdk_login_id=0,
        ssid="123",
    )

    assert intent.to_extra_dict()[EZVIZ_PLAYER_EXTRA_LAN_USERID] == 123
    assert intent.to_extra_dict()[EZVIZ_PLAYER_EXTRA_WIFI_SSID] == "123"


def test_ezviz_lan_playback_intent_rejects_failed_login_id() -> None:
    with pytest.raises(PyEzvizError, match="successful login id"):
        ezviz_lan_playback_intent("CAM123", channel_number=1, netsdk_login_id=-1)


def test_parse_ezviz_local_device_decodes_device_content() -> None:
    device = parse_ezviz_local_device(
        {
            "deviceSerial": "CAM123",
            "deviceName": "Test Camera",
            "deviceModel": "C8C",
            "category": "IPC",
            "deviceCategory": "IPC",
            "groupId": "-1",
            "deviceContent": (
                '{"deviceIP":"192.0.2.44","deviceType":1,'
                '"deviceEncType":2,"isLowPower":0,'
                '"deviceMaxActLimit":30,"deviceSdkVersion":4,'
                '"deviceRand":"abc","deviceRoleType":5}'
            ),
        }
    )

    assert device.serial == "CAM123"
    assert device.name == "Test Camera"
    assert device.group_id == -1
    assert device.content is not None
    assert device.content.device_ip == "192.0.2.44"
    assert device.content.device_enc_type == 2
    assert device.endpoint is not None
    assert device.endpoint.host == "192.0.2.44"


def test_ezviz_lan_live_view_params_match_player_lan_shape() -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123",
        host="192.0.2.10",
        net_host="203.0.113.10",
        command_port=9010,
        net_command_port=8010,
        stream_port=9020,
        net_stream_port=9030,
    )

    params = ezviz_lan_live_view_params(
        endpoint,
        channel_number=2,
        channel_serial="CAM123-CH2",
        channel_index="2",
        channel_count=4,
        netsdk_login_id=42,
    )

    assert params.channel_serial == "CAM123-CH2"
    assert params.channel_index == "2"
    assert params.channel_count == 4
    assert params.preplay_sps_type == EZVIZ_PREPLAY_SPS_TYPE
    assert params.stream_source == EZVIZ_STREAM_SOURCE_LIVE_MINE
    assert params.stream_inhibit == EZVIZ_STREAM_INHIBIT_LAN
    assert params.stream_timeout_ms == EZVIZ_STREAM_TIMEOUT_MS
    assert params.stream_type == 1
    assert params.video_level == EZVIZ_LAN_MAIN_VIDEO_LEVEL
    assert params.device_ip == "203.0.113.10"
    assert params.device_local_ip == "192.0.2.10"
    assert params.device_cmd_port == 8010
    assert params.device_cmd_local_port == 9010
    assert params.device_stream_local_port == 9020
    assert params.device_stream_port == 9030
    assert params.netsdk_login_id == 42
    assert params.netsdk_channel_number == 2
    assert params.to_init_param_dict() == {
        "szDevSerial": "CAM123",
        "szChnlSerial": "CAM123-CH2",
        "szChnlIndex": "2",
        "szDevIP": "203.0.113.10",
        "szDevLocalIP": "192.0.2.10",
        "iDevCmdPort": 8010,
        "iDevCmdLocalPort": 9010,
        "iDevStreamPort": 9030,
        "iDevStreamLocalPort": 9020,
        "iChannelCount": 4,
        "iP2PSPS": EZVIZ_PREPLAY_SPS_TYPE,
        "iStreamInhibit": EZVIZ_STREAM_INHIBIT_LAN,
        "iStreamSource": EZVIZ_STREAM_SOURCE_LIVE_MINE,
        "iStreamType": 1,
        "iStreamTimeOut": EZVIZ_STREAM_TIMEOUT_MS,
        "iVideoLevel": 0,
        "iChannelNumber": 2,
        "iNetSDKUserId": 42,
        "iNetSDKChannelNumber": 2,
    }


def test_ezviz_lan_preview_plan_matches_native_call_sequence() -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CAM123",
        host="192.0.2.10",
        command_port=9010,
        stream_port=9020,
    )

    plan = ezviz_lan_preview_plan(
        endpoint,
        "ABCDEF",
        channel_number=1,
        stream_type=1,
        netsdk_login_id=7,
    )

    assert plan.login_candidates[0].api == "NET_DVR_Login_V40"
    assert plan.login_candidates[0].port == HCNETSDK_DEFAULT_TLS_PORT
    assert plan.login_candidates[1].port == 9010
    assert plan.live_view.to_init_param_dict()["iNetSDKUserId"] == 7
    assert plan.post_start_keyframe_api == HCNETSDK_MAKE_KEYFRAME_MAIN
    assert plan.post_start_keyframe_request is not None
    assert plan.post_start_keyframe_request.api == HCNETSDK_MAKE_KEYFRAME_MAIN
    assert plan.post_start_keyframe_request.netsdk_login_id == 7
    assert plan.post_start_keyframe_request.netsdk_channel_number == 1
    assert plan.real_play_request is not None
    assert plan.real_play_request.to_native_args_hint()["login_id"] == 7
    assert plan.real_play_request.client_info.to_native_dict()["lChannel"] == 1
    assert plan.play_device_login is not None
    assert plan.play_device_login.api == EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE
    assert plan.native_call_sequence() == (
        EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE,
        "NativeApi.createClient",
        "NativeApi.startPreview",
        HCNETSDK_MAKE_KEYFRAME_MAIN,
    )


def test_ezviz_lan_complete_playback_path_models_app_flow() -> None:
    endpoint = HcNetSdkLanEndpoint(
        serial="CS-CV310-A0-1B2WFR0120200927CCRRTEST123456",
        host="192.0.2.10",
        command_port=8000,
        stream_port=0,
    )

    path = ezviz_lan_complete_playback_path(
        endpoint,
        "ABCDEF",
        settings_login_id=0,
        play_device_login_id=7,
        analog_channel_count=1,
        digital_channel_count=0,
        analog_start_channel=1,
        digital_start_channel=33,
        stream_type=EZVIZ_LAN_MAIN_STREAM_TYPE,
    )

    assert path.settings_login_candidates[0].api == "NET_DVR_Login_V40"
    assert path.settings_login_candidates[0].https is True
    assert path.settings_login_candidates[1].port == 8000
    assert path.settings_login_id == 0
    assert path.channel_number == 1
    assert path.playback_intent.to_extra_dict() == {
        EZVIZ_PLAYER_EXTRA_DEVICE_ID: "CS-CV310-A0-1B2WFR0120200927CCRRTEST123456",
        EZVIZ_PLAYER_EXTRA_CHANNEL_NO: 1,
        EZVIZ_PLAYER_EXTRA_LAN_FLAG: EZVIZ_PLAYER_LAN_FLAG_HCNETSDK,
        EZVIZ_PLAYER_EXTRA_LAN_USERID: -1,
        EZVIZ_PLAYER_EXTRA_WIFI_SSID: "",
    }
    assert path.play_device_login_id == 7
    assert path.live_view.to_init_param_dict()["iNetSDKUserId"] == 7
    assert path.live_view.to_init_param_dict()["iNetSDKChannelNumber"] == 1
    assert path.post_start_keyframe_request is not None
    assert path.post_start_keyframe_request.api == HCNETSDK_MAKE_KEYFRAME_MAIN
    assert path.call_sequence() == (
        EZVIZ_HCNETUTIL_LOGIN_V40,
        EZVIZ_LAN_ACTIVITY_CHANNEL_HANDOFF,
        EZVIZ_PREVIEW_BACK_START_LAN_VIDEO_PLAY,
        EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE,
        "NativeApi.createClient",
        "NativeApi.startPreview",
        HCNETSDK_MAKE_KEYFRAME_MAIN,
    )


def test_ezviz_lan_complete_playback_path_requires_play_device_login() -> None:
    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")

    with pytest.raises(PyEzvizError, match="play-device login"):
        ezviz_lan_complete_playback_path(
            endpoint,
            "ABCDEF",
            settings_login_id=0,
            play_device_login_id=-1,
            analog_channel_count=1,
            digital_channel_count=0,
            analog_start_channel=1,
            digital_start_channel=33,
        )


def test_ezviz_lan_preview_plan_forwards_channel_identity() -> None:
    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")

    plan = ezviz_lan_preview_plan(
        endpoint,
        "ABCDEF",
        channel_number=3,
        channel_serial="CAM123-CH3",
        channel_index="3",
        channel_count=4,
    )

    init_param = plan.live_view.to_init_param_dict()
    assert init_param["szChnlSerial"] == "CAM123-CH3"
    assert init_param["szChnlIndex"] == "3"
    assert init_param["iChannelCount"] == 4
    assert init_param["iP2PSPS"] == EZVIZ_PREPLAY_SPS_TYPE


def test_ezviz_lan_video_qualities_match_lan_item_holder() -> None:
    qualities = ezviz_lan_video_qualities()

    assert qualities[0].stream_type == EZVIZ_LAN_MAIN_STREAM_TYPE
    assert qualities[0].video_level == EZVIZ_LAN_MAIN_VIDEO_LEVEL
    assert qualities[0].native_video_level == 0
    assert qualities[1].stream_type == EZVIZ_LAN_SUB_STREAM_TYPE
    assert qualities[1].video_level == EZVIZ_LAN_SUB_VIDEO_LEVEL
    assert qualities[1].native_video_level == 2


def test_ezviz_native_video_level_matches_player_conversion() -> None:
    assert ezviz_native_video_level(-1) == 3
    assert ezviz_native_video_level(0) == 2
    assert ezviz_native_video_level(1) == 1
    assert ezviz_native_video_level(2) == 0
    assert ezviz_native_video_level(3) == 4
    assert ezviz_native_video_level(4) == 5


def test_ezviz_lan_preview_plan_uses_sub_keyframe_for_sub_stream() -> None:
    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")

    plan = ezviz_lan_preview_plan(
        endpoint,
        "ABCDEF",
        stream_type=2,
        netsdk_login_id=7,
    )

    assert plan.post_start_keyframe_api == HCNETSDK_MAKE_KEYFRAME_SUB
    assert plan.post_start_keyframe_request is not None
    assert plan.post_start_keyframe_request.netsdk_login_id == 7
    assert plan.post_start_keyframe_request.netsdk_channel_number == 1
    assert plan.live_view.video_level == EZVIZ_LAN_SUB_VIDEO_LEVEL
    assert plan.live_view.to_init_param_dict()["iVideoLevel"] == 2


def test_ezviz_lan_preview_plan_allows_explicit_video_level() -> None:
    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")

    plan = ezviz_lan_preview_plan(
        endpoint,
        "ABCDEF",
        stream_type=2,
        video_level=3,
    )

    assert plan.live_view.video_level == 3
    assert plan.live_view.to_init_param_dict()["iVideoLevel"] == 4


def test_ezviz_lan_preview_plan_skips_keyframe_without_login_id() -> None:
    endpoint = HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10")

    plan = ezviz_lan_preview_plan(endpoint, "ABCDEF")

    assert plan.post_start_keyframe_api is None
    assert plan.real_play_request is None
    assert plan.native_call_sequence() == (
        EZVIZ_DEVICE_INFO_EX_LOGIN_PLAY_DEVICE,
        "NativeApi.createClient",
        "NativeApi.startPreview",
    )


class _FragmentedSocket:
    def __init__(self, chunks: list[bytes]) -> None:
        self._buffer = b"".join(chunks)

    def recv(self, length: int) -> bytes:
        chunk = self._buffer[:length]
        self._buffer = self._buffer[length:]
        return chunk


class _FakeSocket(_FragmentedSocket):
    def __init__(self, chunks: list[bytes]) -> None:
        super().__init__(chunks)
        self.sent: list[bytes] = []
        self.closed = False
        self.timeout: float | None = None
        self.timeout_history: list[float | None] = []

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def close(self) -> None:
        self.closed = True

    def gettimeout(self) -> float | None:
        return self.timeout

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout
        self.timeout_history.append(timeout)


class _AckControlSocket(_FakeSocket):
    """Control socket that counts reads and records SO_LINGER changes."""

    def __init__(self, chunks: list[bytes]) -> None:
        super().__init__(chunks)
        self.recv_calls = 0
        self.linger: list[bytes] = []

    def recv(self, length: int) -> bytes:
        self.recv_calls += 1
        return super().recv(length)

    def setsockopt(self, level: int, option: int, value: bytes) -> None:
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_LINGER)
        self.linger.append(value)


class _SilentControlSocket(_AckControlSocket):
    """Control socket that accepts the frame but never answers."""

    def __init__(self, clock: list[float], events: list[object]) -> None:
        super().__init__([])
        self._clock = clock
        self._events = events

    def sendall(self, data: bytes) -> None:
        super().sendall(data)
        self._events.append("sent")

    def recv(self, length: int) -> bytes:
        self._events.append(("recv", self.timeout))
        assert self.timeout is not None
        self._clock[0] += self.timeout
        raise TimeoutError("timed out")


def _ptz_ack_test_client(
    rsa_key: Any, controls: list[_FakeSocket]
) -> tuple[HcNetSdkPurePythonClient, list[_FakeSocket]]:
    challenge = b"0123456789abcdef0123456789abcdef"
    login = _FakeSocket(
        [
            build_hcnetsdk_tcp_frame(
                PKCS1_v1_5.new(rsa_key.publickey()).encrypt(challenge) + b"s" * 64
            ),
            build_hcnetsdk_tcp_frame(
                HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + b"CAM123\x00", field_4=0x10A24BF1
            ),
        ]
    )
    sockets: list[_FakeSocket] = [login, *controls]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        sock = sockets.pop(0)
        sock.timeout = timeout
        return sock

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        timeout=HCNETSDK_COMMAND_PORT_TEST_TIMEOUT,
        socket_factory=socket_factory,
        rsa_key=rsa_key,
    )
    return client, sockets


def test_hcnetsdk_ptz_control_ack_timeout_counts_from_the_written_frame() -> None:
    rsa_key = RSA.generate(1024)
    clock = [50.0]
    events: list[object] = []
    control = _SilentControlSocket(clock, events)
    client, sockets = _ptz_ack_test_client(rsa_key, [control])

    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        client.ptz_control(
            EzvizPtzCommand.RIGHT,
            speed=4,
            ack_timeout=0.5,
            on_sent=lambda: events.append("on_sent"),
            monotonic=lambda: clock[0],
        )

    # The read is bounded by ack_timeout, not by the 3 s socket timeout.
    assert events == ["sent", "on_sent", ("recv", 0.5)]
    assert clock == [50.5]
    assert sockets == []
    assert control.closed is True
    # Closed with a reset, so a lost start is not retransmitted later.
    assert control.linger == [struct.pack("ii", 1, 0)]


def test_hcnetsdk_ptz_control_reports_written_frame_before_the_ack() -> None:
    rsa_key = RSA.generate(1024)
    events: list[object] = []
    control = _AckControlSocket([PTZ_COMMAND_PORT_ACK])
    client, _ = _ptz_ack_test_client(rsa_key, [control])

    response = client.ptz_control(
        EzvizPtzCommand.RIGHT,
        speed=4,
        ack_timeout=0.5,
        on_sent=lambda: events.append((len(control.sent), control.recv_calls)),
    )

    # One frame written and nothing read yet when on_sent runs.
    assert events == [(1, 0)]
    assert control.recv_calls > 0
    assert response.response.to_bytes() == PTZ_COMMAND_PORT_ACK
    # An acknowledged frame gets a normal close.
    assert control.linger == [struct.pack("ii", 1, 0), struct.pack("ii", 0, 0)]


class _TrickleLoginSocket(_FakeSocket):
    """Login socket that returns one byte per read, one clock second apart."""

    def __init__(self, clock: list[float]) -> None:
        super().__init__([b"\x00" * 4096])
        self._clock = clock

    def recv(self, length: int) -> bytes:
        self._clock[0] += 1.0
        return super().recv(1)


def test_hcnetsdk_ptz_control_deadline_bounds_the_whole_login() -> None:
    clock = [10.0]
    deadline = 12.5
    login = _TrickleLoginSocket(clock)
    sockets: list[_FakeSocket] = [login]

    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        sock = sockets.pop(0)
        sock.timeout = timeout
        return sock

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        local_ip="192.0.2.56",
        timeout=HCNETSDK_COMMAND_PORT_TEST_TIMEOUT,
        socket_factory=socket_factory,
        rsa_key=RSA.generate(1024),
    )
    with pytest.raises(EzvizLocalSdkDeadlineExpired):
        client.ptz_control(
            EzvizPtzCommand.RIGHT,
            action=EZVIZ_LAN_PTZ_ACTION_STOP,
            deadline=deadline,
            monotonic=lambda: clock[0],
        )

    # Each byte arrives inside the socket timeout; only the deadline stops it.
    assert clock[0] <= deadline + 1.0
    assert login.closed is True


def test_hcnetsdk_ptz_control_without_ack_timeout_keeps_the_normal_close() -> None:
    rsa_key = RSA.generate(1024)
    control = _AckControlSocket([PTZ_COMMAND_PORT_ACK])
    client, _ = _ptz_ack_test_client(rsa_key, [control])

    client.ptz_control(EzvizPtzCommand.RIGHT, action=EZVIZ_LAN_PTZ_ACTION_STOP, speed=4)

    assert control.linger == []


@pytest.mark.parametrize("ack_timeout", [0.0, -1.0, float("nan")])
def test_hcnetsdk_ptz_control_rejects_invalid_ack_timeout(ack_timeout: float) -> None:
    def socket_factory(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        raise AssertionError("connected despite an invalid ack_timeout")

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="CAM123", host="192.0.2.10"),
        b"123456",
        socket_factory=socket_factory,
    )
    with pytest.raises(PyEzvizError, match="ack_timeout"):
        client.ptz_control(EzvizPtzCommand.RIGHT, ack_timeout=ack_timeout)


@pytest.mark.parametrize("result", ["changed", "unchanged", "unsupported", "mismatch"])
def test_set_camera_wdr_preserves_configuration(monkeypatch, result):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "password")
    size = 86 if result == "unsupported" else 152
    raw = bytearray(range(size))
    raw[:4] = size.to_bytes(4, "big")
    raw[52] = int(result == "unchanged")
    before = ezviz_lan_camera_param_config(raw)
    raw[52] = 1
    after = ezviz_lan_camera_param_config(raw)
    reads = iter([before, before if result == "mismatch" else after])
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, "dvr_config", lambda _: next(reads).raw)
    monkeypatch.setattr(client, "execute_template", writes.append)
    if result in ("unsupported", "mismatch"):
        with pytest.raises(PyEzvizError, match=r"Unsupported|read-back"):
            client.set_camera_wdr(True)
    else:
        assert client.set_camera_wdr(True) == after
    if result in ("unchanged", "unsupported"):
        assert not writes
    else:
        assert len(writes) == 1
        assert writes[0].command_id == 0x111095
        assert writes[0].body_tail == bytes(raw)


@pytest.mark.parametrize("size", [12, 20, 21, 28, 29, 116, 117, 118, 119, 152])
def test_camera_reported_fields_respect_declared_size(size):
    # Nonzero values beyond the declared prefix must not appear in the parsed result.
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[20], raw[28], raw[116], raw[118] = 13, 0, 1, 3
    image = ezviz_lan_camera_param_config(raw)
    assert image.white_balance_mode == (13 if size > 20 else None)
    assert image.exposure_mode == (0 if size > 28 else None)
    assert image.power_line_frequency_hz == (60 if size > 116 else None)
    assert image.mirror_mode == (3 if size > 118 else None)


@pytest.mark.parametrize(
    ("value", "supported"),
    [
        ("0,1,2,3", True),
        ("0, 1, 03", True),
        ("0,1,2", False),
        ("13", False),
        (None, None),
        ("", None),
        ("0-3", None),
        ("x,3", None),
        ("3,", None),
    ],
)
def test_timed_day_night_advertised_modes(value, supported):
    ability = EzvizLanIpcFrontParameterAbility(
        has_camera_para=True, day_night_filter_type_range=value
    )
    assert ability.timed_day_night_supported is supported


@pytest.mark.parametrize(
    "mode,reserved,active",
    [(2, 0, False), (2, 1, False), (3, 0, True), (3, 1, True), (255, 1, None)],
)
def test_timed_day_night_mode_not_reserved_byte(mode, reserved, active):
    raw = bytearray(152)
    raw[:4] = len(raw).to_bytes(4, "big")
    raw[72:74] = bytes((mode, reserved))
    assert ezviz_lan_camera_param_config(raw).timed_day_night_active is active
    assert ezviz_lan_camera_param_config(bytes(12)).timed_day_night_active is None


def test_camera_reported_fields_unknown_frequency():
    raw = bytearray([255] * 152)
    raw[:4] = len(raw).to_bytes(4, "big")
    image = ezviz_lan_camera_param_config(raw)
    assert image.power_line_frequency_hz is None
    assert image.white_balance_mode == image.exposure_mode == image.mirror_mode == 255


@pytest.mark.parametrize("case", ["changed", "same", "layout", "unknown", "sibling", "rejected"])
def test_grouped_video_effects_one_preserving_write(monkeypatch, case):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    size = 128 if case == "layout" else 152
    original = bytearray(range(size))
    original[:4] = size.to_bytes(4, "big")
    target = bytes([0, 100, 79, 23])
    if case == "same":
        original[4:8] = target
    if case == "unknown":
        original[7] = 255
    expected = original[:]
    expected[4:8] = target
    reply = expected[:]
    if case == "sibling":
        reply[-1] ^= 1
    if case == "rejected":
        reply = original
    reads = [ezviz_lan_camera_param_config(original)]
    if case in ("changed", "sibling", "rejected"):
        reads.append(ezviz_lan_camera_param_config(reply))
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, "dvr_config", lambda _: reads.pop(0).raw)
    monkeypatch.setattr(client, "execute_template", writes.append)
    levels = dict(brightness=0, contrast=100, sharpness=79, saturation=23)
    if case in ("same", "changed"):
        result = client.set_camera_video_effects(**levels)
        assert result.raw == expected
    else:
        with pytest.raises(PyEzvizError, match=r"Unsupported|recognized|read-back"):
            client.set_camera_video_effects(**levels)
    assert not reads
    if case in ("changed", "sibling", "rejected"):
        [write] = writes
        assert write.command_id == 0x111095
        assert write.body_tail == expected
    else:
        assert not writes


@pytest.mark.parametrize("bad", [True, -1, 101, 12.5, "50", None])
def test_grouped_video_effects_reject_invalid_before_io(monkeypatch, bad):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    monkeypatch.setattr(client, "dvr_config", lambda _: pytest.fail("unexpected read"))
    with pytest.raises(PyEzvizError, match="integer from 0 to 100"):
        client.set_camera_video_effects(brightness=50, contrast=50, sharpness=50, saturation=bad)


@pytest.mark.parametrize(
    ("method", "args", "offset"),
    [
        ("set_camera_video_effect", ("brightness", 51), 4),
        ("set_camera_video_effect", ("contrast", 51), 5),
        ("set_camera_video_effect", ("sharpness", 51), 6),
        ("set_camera_video_effect", ("saturation", 51), 7),
        ("set_camera_day_night_mode", (1,), 72),
        ("set_camera_mirror_mode", (3,), 118),
    ],
)
def test_set_camera_imaging_field(monkeypatch, method, args, offset):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "password")
    raw = bytearray(152)
    raw[:4] = len(raw).to_bytes(4, "big")
    before = ezviz_lan_camera_param_config(raw)
    raw[offset] = args[-1]
    after = ezviz_lan_camera_param_config(raw)
    reads = iter([before, after])
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, "dvr_config", lambda _: next(reads).raw)
    monkeypatch.setattr(client, "execute_template", writes.append)
    assert getattr(client, method)(*args) == after
    assert len(writes) == 1
    assert writes[0].body_tail == bytes(raw)


@pytest.mark.parametrize(
    ("setter", "getter", "parser", "command", "size", "offset"),
    [
        ("set_audio_input_volume", "audio_input_param", ezviz_lan_audio_input_param, 0x113202, 8, 1),
        ("set_audio_output_volume", "audioout_volume", ezviz_lan_audio_output_volume, 0x113027, 68, 4),
    ],
)
def test_lan_audio_volume_write(monkeypatch, setter, getter, parser, command, size, offset):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "password")
    payload = bytearray(size)
    if getter == "audioout_volume":
        payload[:2] = size.to_bytes(2, "big")
    before = parser(payload)
    payload[offset] = 75
    after = parser(payload)
    reads = iter([before, after, after])
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, getter, lambda: next(reads))
    monkeypatch.setattr(client, "execute_template", writes.append)
    update = getattr(client, setter)
    with pytest.raises(PyEzvizError, match="0 to 100"):
        update(True)
    assert update(75) == after
    assert update(75) == after
    assert len(writes) == 1
    assert writes[0].command_id == command
    assert writes[0].body_tail == b"\0\0\0\1" + payload


def test_legacy_osd_visibility_round_trip(monkeypatch):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "password")
    payload = bytearray(1968)
    payload[:4] = len(payload).to_bytes(4, "big")
    payload[151] = 1  # The V40 offset has the opposite value.
    before = ezviz_lan_picture_config(payload)
    payload[0x78F] = 1
    after = ezviz_lan_picture_config(payload)
    reads = iter([before, before, after, after])
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, "dvr_config", lambda _: next(reads).raw)
    monkeypatch.setattr(client, "execute_template", writes.append)
    assert not client.osd_visible()
    client.set_osd_visible(True)
    client.set_osd_visible(True)
    assert len(writes) == 1
    assert writes[0].command_id == 0x110011
    assert writes[0].body_tail == b"\0\0\0\1" + payload


def test_camera_parameter_writes_cannot_interleave(monkeypatch):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "password")
    raw = (152).to_bytes(4, "big") + bytes(148)
    first_write = Event()
    second_attempt = Event()
    release_first = Event()
    reads: list[bytes] = []

    def read(_):
        reads.append(raw)
        return raw

    def write(template):
        nonlocal raw
        if not first_write.is_set():
            first_write.set()
            assert release_first.wait(5)
        raw = template.body_tail

    class ObservedLock:
        def __init__(self):
            self.lock = client._settings_lock  # noqa: SLF001
            self.entries = 0

        def __enter__(self):
            self.entries += 1
            if self.entries == 2:
                second_attempt.set()
            self.lock.acquire()

        def __exit__(self, *args):
            self.lock.release()

    monkeypatch.setattr(client, "_settings_lock", ObservedLock())
    monkeypatch.setattr(client, "dvr_config", read)
    monkeypatch.setattr(client, "execute_template", write)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.set_camera_wdr, True)
        try:
            assert first_write.wait(5)
            second = pool.submit(client.set_camera_mirror_mode, 3)
            assert second_attempt.wait(5)
            assert len(reads) == 1
        finally:
            release_first.set()
        assert first.result(timeout=5).wdr_enabled == 1
        assert second.result(timeout=5).wdr_enabled == 1
    assert raw[118] == 3


@pytest.mark.parametrize("case", ["save", "same", "sibling", "bad_start", "missing", "unsupported"])
def test_day_night_schedule_verified_write(monkeypatch, case):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    ability = EzvizLanIpcFrontParameterAbility(
        has_camera_para=True,
        day_night_filter_type_range={"missing": None, "unsupported": "0,1,2"}.get(case, "0,1,2,3"),
    )
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: ability)
    raw = bytearray(range(152))
    raw[:4] = len(raw).to_bytes(4, "big")
    raw[72:83] = bytes([2, 1, 0, 0, 0, 4, 10, 0, 0, 0, 0])
    expected = raw[:]
    expected[72:83] = bytes([3, 1, 7, 19, 0, 4, 10, 12, 13, 24, 25])
    if case == "bad_start":
        raw[81] = 255
    reply = expected[:]
    if case == "sibling":
        reply[77] ^= 1
    reads = [] if case in ("missing", "unsupported") else [expected if case == "same" else raw]
    if case in ("save", "sibling"):
        reads.append(reply)
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(
        client, "dvr_config", lambda _: bytes(reads.pop(0))
    )
    monkeypatch.setattr(client, "execute_template", writes.append)
    if case in ("same", "save"):
        result = client.set_camera_day_night_schedule(begin=(7, 12, 13), end=(19, 24, 25))
        assert result.raw == expected
    else:
        with pytest.raises(PyEzvizError, match=r"advertise|read-back|recognized"):
            client.set_camera_day_night_schedule(begin=(7, 12, 13), end=(19, 24, 25))
    assert not reads
    assert [(w.command_id, w.body_tail) for w in writes] == (
        [(0x111095, expected)] if case in ("save", "sibling") else []
    )


@pytest.mark.parametrize(
    "clock",
    [(0, 0), (24, 0, 0), (-1, 0, 0), (0, 60, 0), (0, 0, 60), (True, 0, 0), (0, 1.5, 0), (0, 0, 0)],
)
def test_day_night_schedule_invalid_before_io(monkeypatch, clock):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: pytest.fail("unexpected IO"))
    with pytest.raises(PyEzvizError, match=r"endpoints|24-hour"):
        client.set_camera_day_night_schedule(begin=(0, 0, 0), end=clock)


@pytest.mark.parametrize("hz", [50, 60])
@pytest.mark.parametrize("case", ["save", "noop", "bad_current", "sibling", "not_saved"])
def test_camera_frequency_verified_write(monkeypatch, hz, case):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    mode = int(hz == 60)
    caps = EzvizLanIpcFrontParameterAbility(
        has_camera_para=True, power_line_frequency_mode_range=str(mode)
    )
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    before = bytearray(range(152))
    before[:4] = len(before).to_bytes(4, "big")
    before[116] = {"noop": mode, "bad_current": 255}.get(case, 1 - mode)
    expected = before[:]
    expected[116] = mode
    reads = [before]
    if case in ("save", "sibling", "not_saved"):
        after = before[:] if case == "not_saved" else expected[:]
        if case == "sibling":
            after[118] ^= 1
        reads.append(after)
    writes: list[HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(
        client, "dvr_config", lambda _: bytes(reads.pop(0))
    )
    monkeypatch.setattr(client, "execute_template", writes.append)
    if case in ("save", "noop"):
        assert client.set_camera_power_line_frequency(hz).power_line_frequency_hz == hz
    else:
        with pytest.raises(PyEzvizError, match=r"recognized|read-back"):
            client.set_camera_power_line_frequency(hz)
    assert not reads
    assert [(w.command_id, w.body_tail) for w in writes] == (
        [] if case in ("noop", "bad_current") else [(0x111095, expected)]
    )


@pytest.mark.parametrize("cap", [None, "", "0", "10", "garbage,1", "0,,1"])
def test_camera_frequency_requires_advertised_target(monkeypatch, cap):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    caps = EzvizLanIpcFrontParameterAbility(
        has_camera_para=True, power_line_frequency_mode_range=cap
    )
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    monkeypatch.setattr(client, "dvr_config", lambda _: pytest.fail("unexpected read"))
    with pytest.raises(PyEzvizError, match="advertise"):
        client.set_camera_power_line_frequency(60)


@pytest.mark.parametrize("hz", [0, 1, 55, True, "50", 60.0])
def test_camera_frequency_invalid_before_io(monkeypatch, hz):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: pytest.fail("unexpected IO"))
    with pytest.raises(PyEzvizError, match="50 or 60"):
        client.set_camera_power_line_frequency(hz)


@pytest.mark.parametrize(
    ("initial", "locked", "options", "should_work"),
    [
        (1, True, "1,3", True),
        (3, False, "1,3", True),
        (3, True, "1,3", True),
        (0, True, "0,1,3", False),
        (2, False, "1,2,3", False),
        (1, True, "1", False),
        (1, True, "1,13", False),
        (1, True, "1,3,bad", False),
        (1, True, None, False),
    ],
)
def test_camera_white_balance_lock(monkeypatch, initial, locked, options, should_work):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    caps = EzvizLanIpcFrontParameterAbility(has_camera_para=True, white_balance_mode_range=options)
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    raw = bytearray(range(152))
    raw[:4] = len(raw).to_bytes(4, "big")
    raw[20] = initial
    expected = raw[:]
    expected[20] = 3 if locked else 1
    writes = []

    def write(template):
        writes.append(template)
        raw[:] = template.body_tail

    monkeypatch.setattr(client, "dvr_config", lambda _: bytes(raw))
    monkeypatch.setattr(client, "execute_template", write)
    if should_work:
        assert client.set_camera_white_balance_locked(locked).raw == expected
    else:
        with pytest.raises(PyEzvizError, match=r"advertise|starting value"):
            client.set_camera_white_balance_locked(locked)
    assert len(writes) == int(should_work and initial != expected[20])


def test_camera_white_balance_rejects_non_boolean_before_io(monkeypatch):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: pytest.fail("unexpected IO"))
    with pytest.raises(PyEzvizError, match="boolean"):
        client.set_camera_white_balance_locked(1)  # type: ignore[arg-type]


@pytest.mark.parametrize("size", [108, 109, 110, 111, 112, 152])
def test_camera_dnr_fields_respect_reported_size(size):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[108:112] = bytes([2, 50, 41, 73])
    cfg = ezviz_lan_camera_param_config(raw)
    assert cfg.digital_noise_reduction_mode == (2 if size > 108 else None)
    assert cfg.digital_noise_reduction_level == (50 if size > 109 else None)
    assert cfg.digital_noise_spatial_level == (41 if size > 110 else None)
    assert cfg.digital_noise_temporal_level == (73 if size > 111 else None)


@pytest.mark.parametrize(
    ("mode", "current", "target", "ok"),
    [(1, 50, 51, True), (1, 51, 50, True), (1, 50, 50, True), (0, 50, 51, False),
     (2, 50, 51, False), (1, 49, 51, False), (1, 50, 52, False)],
)
def test_normal_dnr_guarded_update(monkeypatch, mode, current, target, ok):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "test")
    caps = EzvizLanIpcFrontParameterAbility(
        has_camera_para=True, digital_noise_reduction_enable_range="0,1,2",
        digital_noise_reduction_level=EzvizLanIpcFrontParameterRange(minimum=50, maximum=51),
    )
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    raw = bytearray(range(152))
    raw[:4] = len(raw).to_bytes(4, "big")
    raw[108:110] = bytes([mode, current])
    expected = raw[:]
    expected[109] = target
    writes = []

    def write(template):
        writes.append(template)
        raw[:] = template.body_tail

    monkeypatch.setattr(client, "dvr_config", lambda _: bytes(raw))
    monkeypatch.setattr(client, "execute_template", write)
    if ok:
        assert client.set_camera_normal_dnr_level(target).raw == expected
    else:
        with pytest.raises(PyEzvizError, match=r"mode|starting value|advertise"):
            client.set_camera_normal_dnr_level(target)
    assert len(writes) == int(ok and current != target)


@pytest.mark.parametrize("size", [12, 13, 14, 152])
def test_camera_gain_fields_respect_declared_size(size):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[12:14] = bytes([100, 0])
    image = ezviz_lan_camera_param_config(raw)
    assert image.gain_level == (100 if size > 12 else None)
    assert image.user_gain_level == (0 if size > 13 else None)


@pytest.mark.parametrize("size", [32, 33, 34, 35, 36, 152])
def test_configured_exposure_is_complete_big_endian_field(size):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[32:36] = (10000).to_bytes(4, "big")
    raw[36:40] = (42).to_bytes(4, "big")
    cfg = ezviz_lan_camera_param_config(raw)
    assert cfg.configured_exposure_time_us == (10000 if size >= 36 else None)


@pytest.mark.parametrize(
    ("mode", "size", "expected"),
    [(1, 36, 10000), (0, 152, None), (255, 152, None), (1, 35, None), (1, 28, None)],
)
def test_automatic_exposure_ceiling_requires_auto_mode_and_complete_time(mode, size, expected):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[28] = mode
    raw[32:36] = (10000).to_bytes(4, "big")
    raw[36:40] = (42).to_bytes(4, "big")
    assert ezviz_lan_camera_param_config(raw).automatic_exposure_ceiling_us == expected


@pytest.mark.parametrize("size", [21, 22, 23, 152])
def test_manual_white_balance_gains_respect_declared_size(size):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[20:23] = bytes([1, 0, 47])
    cfg = ezviz_lan_camera_param_config(raw)
    assert cfg.manual_white_balance_red_gain == (0 if size >= 22 else None)
    assert cfg.manual_white_balance_blue_gain == (47 if size >= 23 else None)


def test_local_reboot_requires_confirmation_before_connecting() -> None:
    def unexpected(*args: object) -> None:
        pytest.fail("No socket should be opened")

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial="C00000001", host="192.0.2.10"),
        "synthetic",
        socket_factory=unexpected,
    )
    with pytest.raises(PyEzvizError, match="confirm=True"):
        client.reboot_camera()


def _identity_checked_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    expected_serial: str,
    serial_field: bytes,
    login_status: int,
    control: _FakeSocket,
) -> tuple[HcNetSdkPurePythonClient, _FakeSocket, list[_FakeSocket]]:
    login = _FakeSocket(
        [
            build_hcnetsdk_tcp_frame(
                HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + serial_field,
                field_4=0x10A24BF1,
                field_8=login_status,
            ),
        ]
    )
    # Login cryptography is tested separately. Feed the real session parser
    # device-shaped status and identity bytes; do not generate a key for a mock.
    def scripted_login(
        transport: HcNetSdkCommandPortClient, **_kwargs: object
    ) -> HcNetSdkCommandPortLoginSession:
        transport.connect()
        return parse_hcnetsdk_command_port_login_session(
            parse_hcnetsdk_tcp_frame(build_hcnetsdk_tcp_frame()),
            transport.read_tcp_frame(max_frame_bytes=4096),
            challenge=b"0123456789abcdef0123456789abcdef",
        )

    monkeypatch.setattr(HcNetSdkCommandPortClient, "login", scripted_login)
    sockets = [login, control]

    def connect(address: tuple[str, int], timeout: float | None) -> _FakeSocket:
        assert address == ("192.0.2.10", 8000)
        return sockets.pop(0)

    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint(serial=expected_serial, host="192.0.2.10"),
        "synthetic",
        local_ip="192.0.2.56",
        socket_factory=connect,
    )
    return client, login, sockets


@pytest.mark.parametrize(
    ("expected", "status", "reply", "error"),
    [
        ("C00000001", 1, "jpeg", None),
        ("C00000002", 1, "", "serial"),
        ("", 1, "", "serial"),
        ("C00000001", 23, "", "login"),
        ("C00000001", 1, "rejected", "status 23"),
        ("C00000001", 1, "empty", "JPEG"),
        ("C00000001", 1, "oversize", "exceeds|too large"),
    ],
)
def test_local_jpeg_single_authenticated_request(
    monkeypatch: pytest.MonkeyPatch,
    expected: str,
    status: int,
    reply: str,
    error: str | None,
) -> None:
    # A NUL, metadata thumbnail and nonzero alignment bytes must not be
    # treated as text delimiters, an early EOI, or part of the returned JPEG.
    jpeg = bytes.fromhex(
        "ffd8 ffe1 0006 ffd8 ffd9 ffc0 000b 08 0001 0001 01 01 11 00"
        "ffda 0008 01 01 00 00 3f 00 0102 ffd9"
    )
    frame = build_hcnetsdk_tcp_frame(
        jpeg + b"abc" if reply in ("jpeg", "rejected") else b"",
        field_8=23 if reply == "rejected" else 1,
    )
    if reply == "oversize":
        frame = (16 + 2 * 1024 * 1024 + 1).to_bytes(4, "big") + frame[4:]
    control = _FakeSocket([frame[:9], frame[9:]])
    client, login, sockets = _identity_checked_client(
        monkeypatch,
        expected_serial=expected,
        serial_field=b"CS-CV310-C00000001\x00",
        login_status=status,
        control=control,
    )
    client.rsa_key = object()  # scripted_login supplies a synthetic session
    if error is None:
        assert client.capture_jpeg() == jpeg
    else:
        with pytest.raises(PyEzvizError, match=error):
            client.capture_jpeg()
    assert login.closed == bool(expected)
    if not reply:
        assert not control.sent
        assert sockets == ([control] if expected else [login, control])
    else:
        assert control.closed and not sockets
        (request,) = control.sent
        sent = parse_hcnetsdk_tcp_frame(request)
        assert sent.header.field_12 == 0x30009
        assert sent.body[16:] == bytes.fromhex("00000001 00ff 0001")


@pytest.mark.parametrize(
    ("expected_serial", "login_status", "reply", "error"),
    [
        ("C00000001", 1, build_hcnetsdk_tcp_frame(field_8=1), None),
        ("LC1C-C00000001", 1, build_hcnetsdk_tcp_frame(field_8=1), None),
        ("C00000002", 1, b"", "serial"),
        ("001", 1, b"", "serial"),
        ("", 1, b"", "serial"),
        ("C00000001", 23, b"", "login"),
        ("C00000001", 1, build_hcnetsdk_tcp_frame(field_8=23), "status 23"),
        ("C00000001", 1, b"", "outcome unknown"),
        ("C00000001", 1, bytes(8), "outcome unknown"),
        ("C00000001", 1, bytes(8) + bytes.fromhex("0000000100000000"), "outcome unknown"),
        ("C00000001", 1, build_hcnetsdk_tcp_frame(b"extra", field_8=1), "outcome unknown"),
    ],
)
def test_local_reboot_checks_identity_and_never_replays(
    monkeypatch: pytest.MonkeyPatch,
    expected_serial: str,
    login_status: int,
    reply: bytes,
    error: str | None,
) -> None:
    control = _FakeSocket([reply])
    client, login, sockets = _identity_checked_client(
        monkeypatch,
        expected_serial=expected_serial,
        serial_field=b"LC1C-C00000001\x00",
        login_status=login_status,
        control=control,
    )
    if error is None:
        assert client.reboot_camera(confirm=True) is True
    else:
        with pytest.raises(PyEzvizError, match=error):
            client.reboot_camera(confirm=True)
    if error in ("serial", "login"):
        assert not control.sent
        assert login.closed == bool(expected_serial)
        assert sockets == ([control] if expected_serial else [login, control])
        return
    assert login.closed and control.closed and not sockets
    (sent,) = control.sent
    frame = parse_hcnetsdk_tcp_frame(sent)
    assert frame.header.field_12 == 0x30900
    assert frame.header.total_length == 32
    assert frame.body[4:] == HCNETSDK_COMMAND_PORT_TEST_SESSION_ID + bytes(8)


@pytest.mark.parametrize("serial_field", [b"LC1C-C000\xff00001", b"LC1C-\nC00000001"])
def test_local_reboot_requires_intact_printable_login_serial(
    monkeypatch: pytest.MonkeyPatch, serial_field: bytes
) -> None:
    control = _FakeSocket([])
    client, login, sockets = _identity_checked_client(
        monkeypatch,
        expected_serial="C00000001", serial_field=serial_field, login_status=1, control=control
    )
    with pytest.raises(PyEzvizError, match="serial"):
        client.reboot_camera(confirm=True)
    assert login.closed and sockets == [control] and not control.sent


@pytest.mark.parametrize("failure", ["write", "read"])
def test_local_reboot_transport_failure_is_ambiguous_and_not_retried(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    class FailingSocket(_FakeSocket):
        def sendall(self, data: bytes) -> None:
            super().sendall(data)
            if failure == "write":
                raise BrokenPipeError("write interrupted")

        def recv(self, length: int) -> bytes:
            raise ConnectionResetError("read interrupted")

    control = FailingSocket([])
    client, login, sockets = _identity_checked_client(
        monkeypatch,
        expected_serial="C00000001", serial_field=b"C00000001", login_status=1, control=control
    )
    with pytest.raises(PyEzvizError, match="outcome unknown") as caught:
        client.reboot_camera(confirm=True)
    assert isinstance(caught.value.__cause__, OSError)
    assert login.closed and control.closed and not sockets
    assert len(control.sent) == 1
