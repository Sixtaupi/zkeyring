# SPDX-License-Identifier: Apache-2.0

# SIGNING_SCRIPT for a build whose MCUboot signature is applied by zkeyring.
function(zkeyring_mcuboot_tasks)
  if(NOT CONFIG_BOOTLOADER_MCUBOOT)
    return()
  endif()

  if(NOT CONFIG_BUILD_OUTPUT_BIN OR NOT IMGTOOL)
    message(FATAL_ERROR "zkeyring requires a .bin build and the MCUboot imgtool")
  endif()

  zephyr_get(boot_signature SYSBUILD LOCAL VAR ZKEYRING_BOOT_SIGNATURE)
  if(boot_signature STREQUAL "unsupported"
     OR CONFIG_MCUBOOT_EXTRA_IMGTOOL_ARGS
     OR CONFIG_MCUBOOT_GENERATE_CONFIRMED_IMAGE OR CONFIG_MCUBOOT_GENERATE_UNSIGNED_IMAGE
     OR CONFIG_MCUBOOT_BOOTLOADER_SIGNATURE_TYPE_PURE OR CONFIG_MCUBOOT_BOOTLOADER_USES_SHA512
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_DIRECT_XIP
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_DIRECT_XIP_WITH_REVERT
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_RAM_LOAD
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_RAM_LOAD_WITH_REVERT
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_SINGLE_APP_RAM_LOAD
     OR CONFIG_MCUBOOT_BOOTLOADER_MODE_FIRMWARE_UPDATER
     OR CONFIG_MCUBOOT_IMGTOOL_UUID_VID OR CONFIG_MCUBOOT_IMGTOOL_UUID_CID)
    message(FATAL_ERROR "This MCUboot configuration is outside the zkeyring .bin signing scope")
  endif()
  if(CONFIG_MCUBOOT_ENCRYPTION_KEY_FILE)
    message(FATAL_ERROR "Set the update recipient in the zkeyring profile's encryption block. "
                        "Configure the decryption key in the MCUboot image.")
  endif()

  # Run the sources of this module, even when zkeyring is also installed.
  cmake_path(SET zkeyring_python_dir NORMALIZE
             "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../scripts/signing")
  set(zkeyring_command "${CMAKE_COMMAND}" -E env
      "--modify" "PYTHONPATH=path_list_prepend:${zkeyring_python_dir}"
      "${PYTHON_EXECUTABLE}" -m zkeyring.cli)

  zephyr_get(use_profile_key SYSBUILD LOCAL VAR ZKEYRING_USE_PROFILE_KEY)
  zephyr_get(config_file SYSBUILD LOCAL VAR ZKEYRING_CONFIG)
  zephyr_get(profile SYSBUILD LOCAL VAR ZKEYRING_PROFILE)
  set(config_override "${config_file}")
  if("${config_file}" STREQUAL "")
    set(config_file "${CONFIG_ZSIGNING_PROFILE_FILE}")
  endif()
  cmake_path(ABSOLUTE_PATH config_file BASE_DIRECTORY "${APPLICATION_SOURCE_DIR}" NORMALIZE)
  if("${profile}" STREQUAL "")
    set(profile "${CONFIG_ZSIGNING_PROFILE}")
  endif()

  if(EXISTS "${config_file}" AND NOT IS_DIRECTORY "${config_file}")
    if(use_profile_key)
      set(profile_key_arg --use-profile-key)
    endif()
    execute_process(
      COMMAND ${zkeyring_command} build-profile --config "${config_file}" --profile "${profile}"
              ${profile_key_arg}
      RESULT_VARIABLE result
      OUTPUT_VARIABLE build_profile
      ERROR_VARIABLE profile_error
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_STRIP_TRAILING_WHITESPACE
    )
    if(NOT result STREQUAL "0")
      message(FATAL_ERROR "Could not resolve the zkeyring build profile.\n${profile_error}")
    endif()
    string(JSON profile_key GET "${build_profile}" signing)
    string(JSON encryption_key GET "${build_profile}" encryption)
    if(NOT profile_key STREQUAL "")
      string(JSON key_file GET "${profile_key}" path)
      string(JSON public_key GET "${profile_key}" pem)
      string(JSON signature_type GET "${profile_key}" signature_type)
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${config_file}")
  elseif(use_profile_key OR NOT CONFIG_ZSIGNING_DEFERRED OR config_override
         OR NOT CONFIG_ZSIGNING_PROFILE_FILE STREQUAL "zkeyring.yaml")
    message(FATAL_ERROR "zkeyring profile file not found: ${config_file}. "
                        "Set CONFIG_ZSIGNING_PROFILE_FILE or ZKEYRING_CONFIG.")
  endif()
  if("${key_file}" STREQUAL "")
    string(CONFIGURE "${CONFIG_MCUBOOT_SIGNATURE_KEY_FILE}" key_file)
    if(key_file STREQUAL "")
      message(FATAL_ERROR "Set the MCUboot signing key file to a supported public PEM")
    endif()
    if(NOT IS_ABSOLUTE "${key_file}")
      if(EXISTS "${APPLICATION_CONFIG_DIR}/${key_file}")
        set(key_file "${APPLICATION_CONFIG_DIR}/${key_file}")
      else()
        set(key_file "${WEST_TOPDIR}/${key_file}")
      endif()
    endif()
    if(NOT EXISTS "${key_file}" OR IS_DIRECTORY "${key_file}")
      message(FATAL_ERROR "MCUboot signing public PEM not found at ${key_file}")
    endif()

    execute_process(
      COMMAND "${PYTHON_EXECUTABLE}" "${IMGTOOL}" keyinfo --require public -k "${key_file}"
      RESULT_VARIABLE result
      OUTPUT_QUIET
      ERROR_VARIABLE imgtool_error
      ERROR_STRIP_TRAILING_WHITESPACE
    )
    if(NOT result STREQUAL "0")
      message(FATAL_ERROR "zkeyring requires a public-only MCUboot PEM and an imgtool with keyinfo.\n"
                          "${IMGTOOL} keyinfo failed with status ${result}.\n${imgtool_error}")
    endif()

    execute_process(
      COMMAND "${PYTHON_EXECUTABLE}" "${IMGTOOL}" getpub -k "${key_file}" --encoding pem
      RESULT_VARIABLE result
      OUTPUT_VARIABLE public_key
      ERROR_VARIABLE imgtool_error
      ERROR_STRIP_TRAILING_WHITESPACE
    )
    if(NOT result STREQUAL "0")
      message(FATAL_ERROR "Could not extract the MCUboot signing public key.\n"
                          "${IMGTOOL} getpub failed with status ${result}.\n${imgtool_error}")
    endif()
    execute_process(
      COMMAND ${zkeyring_command} key-type "${key_file}"
      RESULT_VARIABLE result
      OUTPUT_VARIABLE signature_type
      ERROR_VARIABLE key_error
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_STRIP_TRAILING_WHITESPACE
    )
    if(NOT result STREQUAL "0")
      message(FATAL_ERROR "Could not identify the MCUboot public key.\n${key_error}")
    endif()
  endif()
  if(boot_signature AND NOT signature_type STREQUAL boot_signature)
    message(FATAL_ERROR "MCUboot is configured for ${boot_signature}, but the public key is ${signature_type}")
  endif()
  set(schema 1)
  if(encryption_key)
    if(NOT signature_type STREQUAL "ecdsa-p256" OR CONFIG_MCUBOOT_BOOTLOADER_MODE_SINGLE_APP)
      message(FATAL_ERROR "zkeyring encryption requires ECDSA P-256 and a secondary slot")
    endif()
    zephyr_get(boot_encryption SYSBUILD LOCAL VAR ZKEYRING_BOOT_ENCRYPTION)
    if(boot_signature AND NOT boot_encryption STREQUAL "aes-128")
      message(FATAL_ERROR "The zkeyring profile requires MCUboot P-256/AES-128 encryption. "
                          "Enable CONFIG_BOOT_ENCRYPT_IMAGE in the MCUboot image.")
    endif()
    zephyr_get(save_enctlv SYSBUILD LOCAL VAR ZKEYRING_BOOT_SAVE_ENCTLV)
    if(save_enctlv)
      set(save_enctlv true)
    else()
      set(save_enctlv false)
    endif()
    string(JSON encryption_key_path GET "${encryption_key}" path)
    string(JSON encryption_pem GET "${encryption_key}" pem)
    string(JSON encryption_fingerprint GET "${encryption_key}" fingerprint)
    set(encryption_public_pem "${APPLICATION_BINARY_DIR}/zkeyring-encryption-public.pem")
    file(GENERATE OUTPUT "${encryption_public_pem}" CONTENT "${encryption_pem}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${encryption_key_path}")
    set(schema 2)
    string(CONCAT encryption_metadata ",\n  \"encryption_fingerprint\": \"${encryption_fingerprint}\""
                                    ",\n  \"save_enctlv\": ${save_enctlv}")
  endif()
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${key_file}")
  if(use_profile_key)
    set(ZKEYRING_PROFILE_KEY_DEPENDS
        "${config_file};${key_file};${merge_config_files};${DOTCONFIG};${parsed_kconfig_sources_list}"
        CACHE INTERNAL "Application inputs used to select the MCUboot public key")
  endif()

  if(CONFIG_MCUBOOT_BOOTLOADER_MODE_SINGLE_APP)
    dt_nodelabel(slot NODELABEL "slot0_partition" REQUIRED)
  else()
    dt_nodelabel(slot NODELABEL "slot1_partition" REQUIRED)
  endif()
  dt_prop(slot_size PATH "${slot}" PROPERTY "reg" INDEX 1 REQUIRED)

  if(CONFIG_MCUBOOT_IMGTOOL_OVERWRITE_ONLY)
    set(align 1)
    set(overwrite_only true)
  else()
    dt_chosen(flash_node PROPERTY "zephyr,flash")
    dt_prop(align PATH "${flash_node}" PROPERTY "write-block-size")
    if(NOT align)
      set(align 4)
    endif()
    set(overwrite_only false)
  endif()

  if(NOT KERNEL_NAME MATCHES "^[a-zA-Z0-9_-]+$"
     OR NOT CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(\\+[0-9]+)?$")
    message(FATAL_ERROR "zkeyring requires a simple kernel name and a numeric MCUboot image version")
  endif()

  math(EXPR header_size "${CONFIG_ROM_START_OFFSET}")
  math(EXPR slot_size "${slot_size}")
  math(EXPR align "${align}")

  set(metadata "${APPLICATION_BINARY_DIR}/zkeyring-sign.json")
  set(public_pem "${APPLICATION_BINARY_DIR}/zkeyring-public.pem")
  configure_file(
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/zkeyring-sign.json.in"
    "${metadata}"
    @ONLY
  )
  file(GENERATE OUTPUT "${public_pem}" CONTENT "${public_key}")

  if(CONFIG_ZSIGNING_DEFERRED)
    return()
  endif()

  set(signed_bin "${ZEPHYR_BINARY_DIR}/${KERNEL_NAME}.signed.bin")
  set(signing_outputs "${signed_bin}")
  set(signing_args --output "${signed_bin}")
  if(encryption_key)
    set(encrypted_bin "${ZEPHYR_BINARY_DIR}/${KERNEL_NAME}.signed.encrypted.bin")
    list(APPEND signing_outputs "${encrypted_bin}")
    set(signing_args --output "${encrypted_bin}" --factory-output "${signed_bin}")
    set(BYPRODUCT_KERNEL_SIGNED_ENCRYPTED_BIN_NAME "${encrypted_bin}"
        CACHE FILEPATH "Signed and encrypted kernel bin file" FORCE)
  else()
    unset(BYPRODUCT_KERNEL_SIGNED_ENCRYPTED_BIN_NAME CACHE)
  endif()
  add_custom_command(
    OUTPUT ${signing_outputs}
    COMMAND ${zkeyring_command} sign
            --build-dir "${APPLICATION_BINARY_DIR}"
            --imgtool "${IMGTOOL}"
            --config "${config_file}"
            --profile "${profile}"
            --show-backend
            ${signing_args}
    DEPENDS
      "${logical_target_for_zephyr_elf}"
      "${ZEPHYR_BINARY_DIR}/${KERNEL_BIN_NAME}"
      "${IMGTOOL}"
      "${config_file}"
      "${metadata}"
      "${public_pem}"
      ${encryption_public_pem}
    COMMENT "Signing ${KERNEL_BIN_NAME} with zkeyring"
    # Give zkeyring the terminal, so that it can open a login session for a developer.
    USES_TERMINAL
    VERBATIM
  )
  add_custom_target(zkeyring_sign ALL DEPENDS ${signing_outputs})

  set_property(TARGET runners_yaml_props_target PROPERTY bin_file "${KERNEL_NAME}.signed.bin")
  set(BYPRODUCT_KERNEL_SIGNED_BIN_NAME "${signed_bin}" CACHE FILEPATH "Signed kernel bin file" FORCE)
endfunction()

zkeyring_mcuboot_tasks()
