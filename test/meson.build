catch2 = subproject('catch2', default_options : ['tests=false'])
catch2_with_main_dep = catch2.get_variable('catch2_with_main_dep')

test_sources = [
  'test_arch_portability.cpp',
  'test_optimal_encoding.cpp',
  'test_shake_prg.cpp',
  'test_keygen.cpp',
  'test_pkp_owf.cpp',
  'test_pkp_optimal_encoding.cpp',
  'test_pkp_sign.cpp',
  'test_sign.cpp',
  'test_verify.cpp',
]
test_deps = [catch2_with_main_dep, sdsign_dep]
if get_option('enable_ring_signature')
  test_sources += [
    'ring_signature/test_selector.cpp',
    'ring_signature/test_keys.cpp',
    'ring_signature/test_quicksilver_soundness.cpp',
    'ring_signature/test_sign.cpp',
  ]
  test_deps += [ring_sdsign_dep]
  executable('bench_ring_signature',
    'ring_signature/bench_ring_signature.cpp',
    dependencies : [sdsign_dep, ring_sdsign_dep]
  )
endif
tests_exe = executable('tests',
  test_sources,
  dependencies : test_deps
)
executable('kat_cross_platform',
  'kat_cross_platform.cpp',
  dependencies : [sdsign_dep]
)
test('sdsign-tests', tests_exe,
  timeout : 300,
)
executable('bench_sdsign_keygen',
  'bench_sdsign_keygen.cpp',
  dependencies : [catch2_with_main_dep, sdsign_dep]
)
executable('bench_sdsign_sign',
  'bench_sdsign_sign.cpp',
  dependencies : [catch2_with_main_dep, sdsign_dep]
)
executable('bench_sdsign_verify',
  'bench_sdsign_verify.cpp',
  dependencies : [catch2_with_main_dep, sdsign_dep]
)
executable('bench_sdsign_profile',
  'bench_sdsign_profile.cpp',
  dependencies : [sdsign_dep]
)
