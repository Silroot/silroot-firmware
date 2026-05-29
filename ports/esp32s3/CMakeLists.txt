# ESP-IDF project for the Silroot ESP32-S3 device port.
#
# Build (requires ESP-IDF v5.x and the toolchain on PATH):
#   cd ports/esp32s3
#   idf.py set-target esp32s3
#   idf.py build
#
# The portable core (../../core) and transport (../../transport) are compiled
# into the `main` component (see main/CMakeLists.txt). se_optiga.c / usb_hid.c
# contain TODO(hardware) stubs the human wires to the real OPTIGA Trust M driver
# and the ESP-IDF USB-HID device class.
cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(silroot)
