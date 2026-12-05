# SPDX-License-Identifier: MIT
# Build the DPDK user-space binaries. Requires a pkg-config-visible libdpdk.
project('dpdk-scanner', 'c',
        version: '1.1.0',
        default_options: ['warning_level=2', 'c_std=gnu11'])

dpdk = dependency('libdpdk', required: true)
cc = meson.get_compiler('c')

probe_lib = static_library('probe', 'probe_gen.c',
                           dependencies: dpdk,
                           c_args: ['-Dmain=probe_gen_main'])

executable('probe_gen', 'probe_gen.c', dependencies: dpdk, install: true)

rcv_src = ['rcv_handle.c', 'redis_out.c']
rcv_deps = [dpdk]
rcv_args = []
if get_option('gpu')
  # GPU batch classifier, compiled with nvcc.
  nvcc = find_program('nvcc')
  rcv_src += custom_target('synack_scan_obj',
    input: '../gpu/synack_scan.cu',
    output: 'synack_scan.o',
    depend_files: ['classify.h', 'cookie.h', '../gpu/synack_scan.h'],
    command: [nvcc, '-O2', '-arch=' + get_option('gpu_arch'), '-std=c++14',
              '-Xcompiler', '-fPIC', '-c', '@INPUT@', '-o', '@OUTPUT@'])
  cuda_lib = run_command('sh', '-c',
    'dirname "$(dirname "$(command -v nvcc)")"', check: true).stdout().strip() / 'lib64'
  rcv_deps += [cc.find_library('cudart', dirs: [cuda_lib]),
               cc.find_library('stdc++')]
  rcv_args += ['-DSCAN_WITH_GPU']
endif
executable('rcv_handle', rcv_src, dependencies: rcv_deps, c_args: rcv_args,
           install: true)

test_probe = executable('test_probe', '../tests/test_probe.c',
                        link_with: probe_lib, dependencies: dpdk)
test('probe layout', test_probe, args: [meson.current_build_dir() / 'probe.pcap'])

test_common = executable('test_common', '../tests/test_common.c',
                         dependencies: dpdk)
test('scan space, permutation, cookie, config, banners', test_common,
     args: [meson.current_source_dir() / '../config/probe.yaml'])
