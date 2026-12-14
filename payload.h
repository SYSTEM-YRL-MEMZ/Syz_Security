// ============================================================================
//  Syz Security 0.5.2_test — payload.h
//  安装包内嵌资源清单（X 宏）：ID, 解压后相对路径
//  build-all.ps1 会按同一份清单自动生成 setup.rc，避免两处不一致。
// ============================================================================
#pragma once

// X(资源ID, 相对路径)
#define SYZ_PAYLOAD(X)                    \
    X(1001, L"Syz Security.exe")          \
    X(1002, L"Scan.exe")                  \
    X(1003, L"RealtimeProtection.exe")    \
    X(1004, L"log.exe")                   \
    X(1005, L"SyzService.exe")            \
    X(1006, L"SyzKernel.sys")             \
    X(1007, L"Fonts\\Fonts.ttf")          \
    X(1008, L"icon\\main.ico")            \
    X(1009, L"icon\\main.png")            \
    X(1010, L"README.md")