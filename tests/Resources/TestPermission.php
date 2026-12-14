<?php declare(strict_types=1);

namespace Tests\Resources;

use Flexsyscz\Security\Authorizator\Permission;


final class TestPermission extends Permission
{
	public function load(string $appDir, string $tempDir): self
	{
		$this->loadResources($appDir, $tempDir);
		return $this;
	}
}
