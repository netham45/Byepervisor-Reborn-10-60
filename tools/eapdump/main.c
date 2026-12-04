#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysctl.h>

#include <ps5/kernel.h>

#define FW_1060_RETAIL 0x10600006U
#define SOC_REGULAR 0x840f80

#define EAP_LAYOUT_OID_OFFSET 0x2bdb100ULL
#define EAP_LAYOUT_ARG2_OFFSET (EAP_LAYOUT_OID_OFFSET + 0x20ULL)
#define EAP_LAYOUT_HANDLER_OFFSET 0xd84320ULL
#define EAP_LAYOUT_HANDLER_SIZE 0x8dU
#define EAP_MALLOC_OFFSET 0xc04a50ULL
#define EAP_FREE_OFFSET 0xc04cf0ULL
#define EAP_MALLOC_TYPE_OFFSET 0x2bdb030ULL
#define EAP_VSC_READ_OFFSET 0x4e5b50ULL
#define EAP_SYSCTL_OPAQUE_OFFSET 0x67de50ULL
#define EAP_DUMP_CHUNK 0x10000U
#define EAP_KERNEL_SIZE 0x1000000U
#define EAP_DATA_SIZE 0x2000000U

extern unsigned char eap_dump_handler_start[];
extern unsigned char eap_dump_handler_end[];
int sceKernelGetMainSocId(void);

static uint64_t kaddr(uint64_t offset)
{
  return (uint64_t)KERNEL_ADDRESS_TEXT_BASE + offset;
}

static int read_kernel(uint64_t address, void *output, size_t size)
{
  return kernel_copyout(address, output, size);
}

static int write_kernel(uint64_t address, const void *input, size_t size)
{
  return kernel_copyin(input, address, size);
}

static int checked_write(uint64_t address, const void *input, size_t size)
{
  uint8_t verify[EAP_LAYOUT_HANDLER_SIZE];

  if (size > sizeof(verify) || write_kernel(address, input, size) ||
      read_kernel(address, verify, size))
    return -1;
  return memcmp(input, verify, size) ? -1 : 0;
}

static int patch_marker(uint8_t *handler, size_t handler_size,
                        uint32_t marker, uint64_t target,
                        uint64_t handler_address)
{
  unsigned matches = 0;

  for (size_t offset = 0; offset + sizeof(uint32_t) <= handler_size; ++offset) {
    uint32_t value;
    int64_t displacement;
    int32_t relative;

    memcpy(&value, handler + offset, sizeof(value));
    if (value != marker)
      continue;
    displacement = (int64_t)target -
                   (int64_t)(handler_address + offset + sizeof(uint32_t));
    relative = (int32_t)displacement;
    if ((int64_t)relative != displacement)
      return -1;
    memcpy(handler + offset, &relative, sizeof(relative));
    ++matches;
  }
  return matches == 1 ? 0 : -1;
}

static int prepare_handler(uint8_t *handler, size_t handler_size,
                           uint64_t handler_address)
{
  static const struct {
    uint32_t marker;
    uint64_t target_offset;
  } patches[] = {
    {0x11111111U, EAP_MALLOC_OFFSET},
    {0x22222222U, EAP_VSC_READ_OFFSET},
    {0x33333333U, EAP_SYSCTL_OPAQUE_OFFSET},
    {0x44444444U, EAP_FREE_OFFSET},
    {0x55555555U, EAP_MALLOC_TYPE_OFFSET},
    {0x66666666U, EAP_MALLOC_TYPE_OFFSET},
  };

  for (size_t i = 0; i < sizeof(patches) / sizeof(patches[0]); ++i)
    if (patch_marker(handler, handler_size, patches[i].marker,
                     kaddr(patches[i].target_offset), handler_address))
      return -1;
  return 0;
}

static int dump_region(const char *path, uint32_t address, uint32_t size)
{
  uint8_t *buffer = malloc(EAP_DUMP_CHUNK);
  FILE *output = NULL;
  int result = -1;

  if (!buffer || (size % EAP_DUMP_CHUNK) != 0)
    goto out;
  output = fopen(path, "wb");
  if (!output)
    goto out;

  for (uint32_t offset = 0; offset < size; offset += EAP_DUMP_CHUNK) {
    uint64_t source = (uint64_t)address + offset;
    size_t output_size = EAP_DUMP_CHUNK;

    if (checked_write(kaddr(EAP_LAYOUT_ARG2_OFFSET), &source, sizeof(source)) ||
        sysctlbyname("hw.fcram.eap_layout", buffer, &output_size, NULL, 0) ||
        output_size != EAP_DUMP_CHUNK ||
        fwrite(buffer, 1, EAP_DUMP_CHUNK, output) != EAP_DUMP_CHUNK)
      goto out;
  }
  if (fflush(output) || fsync(fileno(output)))
    goto out;
  result = 0;
out:
  if (output)
    fclose(output);
  if (result)
    unlink(path);
  free(buffer);
  return result;
}

int main(void)
{
  static const uint8_t expected_handler_prefix[16] = {
    0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
    0x53, 0x48, 0x83, 0xec, 0x18, 0x4c, 0x8d, 0x3d,
  };
  uint32_t layout[4];
  size_t layout_size = sizeof(layout);
  uint8_t original[EAP_LAYOUT_HANDLER_SIZE];
  uint8_t replacement[EAP_LAYOUT_HANDLER_SIZE] = {0};
  uint64_t original_arg2;
  uint64_t handler_address = kaddr(EAP_LAYOUT_HANDLER_OFFSET);
  size_t replacement_size =
      (size_t)(eap_dump_handler_end - eap_dump_handler_start);
  int patch_attempted = 0;
  int result = 1;

  if (kernel_get_fw_version() != FW_1060_RETAIL ||
      sceKernelGetMainSocId() != SOC_REGULAR) {
    printf("eapdump: unsupported firmware or model\n");
    return 1;
  }
  if (sysctlbyname("hw.fcram.eap_layout", layout, &layout_size, NULL, 0) ||
      layout_size != sizeof(layout) ||
      layout[1] != EAP_KERNEL_SIZE || layout[3] != EAP_DATA_SIZE ||
      (layout[0] & 0x1ffU) || (layout[2] & 0x1ffU)) {
    printf("eapdump: invalid EAP layout\n");
    return 1;
  }
  if (replacement_size > sizeof(replacement) ||
      read_kernel(handler_address, original, sizeof(original)) ||
      memcmp(original, expected_handler_prefix, sizeof(expected_handler_prefix)) ||
      read_kernel(kaddr(EAP_LAYOUT_ARG2_OFFSET), &original_arg2,
                  sizeof(original_arg2))) {
    printf("eapdump: kernel signature mismatch\n");
    return 1;
  }

  memcpy(replacement, eap_dump_handler_start, replacement_size);
  if (prepare_handler(replacement, replacement_size, handler_address)) {
    printf("eapdump: embedded handler is invalid\n");
    return 1;
  }

  patch_attempted = 1;
  if (checked_write(handler_address, replacement, replacement_size)) {
    printf("eapdump: could not install temporary handler\n");
    goto restore;
  }
  if (dump_region("/data/eap_kernel_fcram.bin", layout[0], layout[1]) ||
      dump_region("/data/eap_data_fcram.bin", layout[2], layout[3])) {
    printf("eapdump: VSC read failed\n");
    goto restore;
  }
  result = 0;

restore:
  if (patch_attempted &&
      (checked_write(handler_address, original, sizeof(original)) ||
       checked_write(kaddr(EAP_LAYOUT_ARG2_OFFSET), &original_arg2,
                     sizeof(original_arg2)))) {
    printf("eapdump: FATAL: kernel restoration failed; reboot required\n");
    return 2;
  }
  if (result == 0)
    printf("eapdump: wrote /data/eap_kernel_fcram.bin and /data/eap_data_fcram.bin\n");
  return result;
}
