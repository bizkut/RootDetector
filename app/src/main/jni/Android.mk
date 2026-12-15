LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := ksu_probe
LOCAL_SRC_FILES := ksu_probe.c
LOCAL_CFLAGS := -O2 -Wall -Wextra
include $(BUILD_SHARED_LIBRARY)
