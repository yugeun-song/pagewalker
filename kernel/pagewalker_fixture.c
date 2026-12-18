/* SPDX-License-Identifier: GPL-2.0-only OR 0BSD */
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/vmalloc.h>

#define QEMU_TEST_DEVICE_ID 0x0005
#define QEMU_NVME_DEVICE_ID 0x0010
#define FIXTURE_VALUE 0xb6cd98e55bd32f71ULL

static struct page *gs_page;
static void *gs_vmalloc;
static void __iomem *gs_pci;
static void __iomem *gs_pcie;
static char gs_targets[192];

module_param_string(targets, gs_targets, sizeof(gs_targets), 0400);

static void __iomem *fixture_map_bar(unsigned int device, u64 *mut_phys)
{
#ifdef CONFIG_PCI
	struct pci_dev *dev = pci_get_device(PCI_VENDOR_ID_REDHAT, device, NULL);
	void __iomem *addr = NULL;

	if (dev != NULL) {
		if ((pci_resource_flags(dev, 0) & IORESOURCE_MEM) != 0 &&
		    pci_resource_len(dev, 0) != 0) {
			addr = ioremap(pci_resource_start(dev, 0), pci_resource_len(dev, 0));
			if (addr != NULL) {
				*mut_phys = pci_resource_start(dev, 0);
			}
		}
		pci_dev_put(dev);
	}
	return addr;
#else
	return NULL;
#endif
}

static int __init fixture_init(void)
{
	u64 pci_phys = 0;
	u64 pcie_phys = 0;

	gs_page = alloc_page(GFP_KERNEL);
	if (gs_page == NULL) {
		return -ENOMEM;
	}
	gs_vmalloc = vmalloc(PAGE_SIZE);
	if (gs_vmalloc == NULL) {
		__free_page(gs_page);
		return -ENOMEM;
	}

	*(u64 *)page_address(gs_page) = FIXTURE_VALUE;
	*(u64 *)gs_vmalloc = FIXTURE_VALUE;
	gs_pci = fixture_map_bar(QEMU_TEST_DEVICE_ID, &pci_phys);
	gs_pcie = fixture_map_bar(QEMU_NVME_DEVICE_ID, &pcie_phys);
	snprintf(gs_targets, sizeof(gs_targets), "%px %llx %px %px %llx %px %llx",
		 page_address(gs_page), (u64)page_to_phys(gs_page), gs_vmalloc,
		 gs_pci, pci_phys, gs_pcie, pcie_phys);
	return 0;
}

static void __exit fixture_exit(void)
{
	if (gs_pcie != NULL) {
		iounmap(gs_pcie);
	}
	if (gs_pci != NULL) {
		iounmap(gs_pci);
	}
	vfree(gs_vmalloc);
	__free_page(gs_page);
}

module_init(fixture_init);
module_exit(fixture_exit);
MODULE_DESCRIPTION("Pagewalker VM mapping fixtures");
MODULE_LICENSE("Dual BSD/GPL");
