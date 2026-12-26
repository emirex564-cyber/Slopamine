#!/usr/bin/env ruby
require "fileutils"
require "pathname"
require "xcodeproj"

dopamine = File.expand_path(ARGV.fetch(0))
filza = File.expand_path(ARGV.fetch(1))
terminus_src = File.join(filza, "terminus")
terminus_dst = File.join(dopamine, "ThirdParty", "FilzaJailed27", "terminus")
momentarius_dir = File.join(dopamine, "Application", "Dopamine", "Exploits", "momentarius")
FileUtils.mkdir_p(File.dirname(terminus_dst))
FileUtils.rm_rf(terminus_dst)
FileUtils.cp_r(terminus_src, terminus_dst)

adapter_h = <<~'H'
  #ifndef terminus_adapter_h
  #define terminus_adapter_h
  int terminus_backend_init(void);
  int terminus_backend_deinit(void);
  #endif
H

adapter_m = <<~'M'
  #import <Foundation/Foundation.h>
  #import <libjailbreak/info.h>
  #import <libjailbreak/primitives_external.h>
  #import "../../../../ThirdParty/FilzaJailed27/terminus/krw/krw.h"
  #import "terminus_adapter.h"

  static int terminus_kread(uint64_t address, void *output, size_t size) {
      return krw_kreadbuf(address, output, size) == KRWStatusOK ? 0 : -1;
  }

  static int terminus_kwrite(uint64_t address, const void *input, size_t size) {
      return krw_kwritebuf(address, input, size) == KRWStatusOK ? 0 : -1;
  }

  int terminus_backend_init(void) {
      int status = krw_init(^(NSString *line) {
          NSLog(@"[Dopamine/Momentarius/Terminus] %@", line);
      });
      if (status == KRWStatusSlideStaged) status = krw_init(nil);
      if (status != KRWStatusOK) return -1;

      KRWInfo info = krw_info();
      uint64_t required = KRWCapabilityArbitraryMappedRead |
                          KRWCapabilityArbitraryMappedWrite;
      if ((info.capabilities & required) != required) {
          krw_deinit();
          return -1;
      }

      gPrimitives.kreadbuf = terminus_kread;
      gPrimitives.kwritebuf = terminus_kwrite;
      gPrimitives.krwMinSafeReadSize = info.primitiveReadSize ?: sizeof(uint64_t);
      gSystemInfo.kernelConstant.slide = info.kernelSlide;
      gSystemInfo.kernelConstant.base = info.kernelBase;
      return 0;
  }

  int terminus_backend_deinit(void) {
      if (gPrimitives.kreadbuf == terminus_kread) gPrimitives.kreadbuf = NULL;
      if (gPrimitives.kwritebuf == terminus_kwrite) gPrimitives.kwritebuf = NULL;
      return krw_deinit() == KRWStatusOK ? 0 : -1;
  }
M

File.write(File.join(momentarius_dir, "terminus_adapter.h"), adapter_h)
File.write(File.join(momentarius_dir, "terminus_adapter.m"), adapter_m)

momentarius = File.join(momentarius_dir, "momentarius.c")
text = File.read(momentarius)
unless text.include?('#include "terminus_adapter.h"')
  text.sub!('#include "momentarius.h"', "#include \"momentarius.h\"\n#include \"terminus_adapter.h\"")
end
text.sub!(/int exploit_init\(const char \*flavor\) \{\n\s*return momentarius_init\(\);\n\}/, <<~'C'.rstrip)
  int exploit_init(const char *flavor) {
      (void)flavor;
      if (terminus_backend_init() != 0) return -1;
      if (momentarius_init() != 0) {
          terminus_backend_deinit();
          return -1;
      }
      return 0;
  }
C
text.sub!(/(if \(\(uintptr_t\)gPrimitives\.physwritebuf == \(uintptr_t\)momentarius_pplwrite_buf\) \{\n\s*gPrimitives\.physwritebuf = NULL;\n\s*\})/, "\1\n    terminus_backend_deinit();")
File.write(momentarius, text)

plist = File.join(momentarius_dir, "Info.plist")
plist_text = File.read(plist)
unless plist_text.include?("<string>24B5089g</string>")
  plist_text.sub!(/(<key>Builds<\/key>\s*<array>)/, "\1\n\t\t\t\t\t\t<string>24B5089g</string>")
end
unless plist_text.include?("<string>27.2</string>")
  range = <<~'P'.strip
    <dict>
      <key>Start</key><string>27.2</string>
      <key>End</key><string>27.2.1</string>
    </dict>
  P
  plist_text.sub!(/(<key>DPSupportedRanges<\/key>\s*<array>)/, "\1\n\t\t\t\t#{range}")
end
File.write(plist, plist_text)

project_path = File.join(dopamine, "Application", "Dopamine.xcodeproj")
project = Xcodeproj::Project.open(project_path)
target = project.targets.find { |candidate| candidate.name == "momentarius" }
raise "momentarius target not found" unless target

relative_root = dopamine
sources = [File.join(momentarius_dir, "terminus_adapter.m")]
sources.concat(Dir[File.join(terminus_dst, "**", "*.m")])
sources.concat(Dir[File.join(terminus_dst, "**", "*.c")])
sources.uniq.each do |path|
  relative = Pathname.new(path).relative_path_from(Pathname.new(relative_root)).to_s
  next if target.source_build_phase.files.any? { |build| build.file_ref && build.file_ref.path == relative }
  ref = project.main_group.new_file(relative)
  target.add_file_references([ref])
end

configs = target.build_configurations
include_paths = [
  "$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/krw",
  "$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/kaslr",
  "$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/kpf",
  "$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/third_party/libgrabkernel2/include",
  "$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/third_party/partial/include"
]
hwx = %w[read read_h12 write_max write_exact6 zero zero_h12 zero_h18]
configs.each do |config|
  settings = config.build_settings
  settings["HEADER_SEARCH_PATHS"] = Array(settings["HEADER_SEARCH_PATHS"]) | include_paths
  settings["GCC_PREPROCESSOR_DEFINITIONS"] = Array(settings["GCC_PREPROCESSOR_DEFINITIONS"]) | ["grab_kernelcache=terminus_grab_kernelcache"]
  flags = Array(settings["OTHER_LDFLAGS"])
  flags << "-lcompression" unless flags.include?("-lcompression")
  hwx.each do |name|
    flag = "-Wl,-sectcreate,__HWX,__#{name},$(SRCROOT)/../ThirdParty/FilzaJailed27/terminus/resources/#{name == "read" ? "read_template" : "#{name}_template"}.hwx"
    flags << flag unless flags.include?(flag)
  end
  settings["OTHER_LDFLAGS"] = flags
end
project.save
puts "Applied Terminus/Momentarius integration to #{project_path}"
